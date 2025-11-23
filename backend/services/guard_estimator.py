import numpy as np
from typing import List, Dict, Tuple
from database.models import Flow, Relay, GuardEstimate
from database.connection import AsyncSessionLocal
from sqlalchemy import select
from datetime import datetime
from config.settings import settings


class GuardEstimator:
    async def update_guard_estimate(self, flow: Flow, exit_relay: Relay, correlation_score: float):
        async with AsyncSessionLocal() as db:
            # Get candidate guards
            guard_result = await db.execute(
                select(Relay).where(
                    Relay.is_guard == True,
                    Relay.is_valid == True
                )
            )
            guards = list(guard_result.scalars().all())
            
            if not guards:
                return
            
            # Compute guard probabilities using Tor routing rules
            guard_probs = await self._compute_guard_probabilities(guards, exit_relay, flow)
            
            # Update or create guard estimates
            for guard, prob in zip(guards, guard_probs):
                # Find existing estimate
                estimate_result = await db.execute(
                    select(GuardEstimate).where(
                        GuardEstimate.guard_fingerprint == guard.id
                    )
                )
                estimate = estimate_result.scalar_one_or_none()
                
                if estimate:
                    # Bayesian update
                    estimate.alpha += correlation_score * prob
                    estimate.beta += correlation_score * (1 - prob)
                    estimate.posterior_probability = estimate.alpha / (estimate.alpha + estimate.beta)
                    estimate.supporting_flows_count += 1
                    estimate.last_updated = datetime.utcnow()
                else:
                    # Create new estimate
                    estimate = GuardEstimate(
                        guard_fingerprint=guard.id,
                        prior_probability=prob,
                        posterior_probability=prob,
                        confidence=correlation_score,
                        alpha=settings.BAYESIAN_ALPHA + correlation_score * prob,
                        beta=settings.BAYESIAN_BETA + correlation_score * (1 - prob),
                        supporting_flows_count=1,
                        first_observed=datetime.utcnow()
                    )
                    db.add(estimate)
            
            await db.commit()
    
    async def _compute_guard_probabilities(self, guards: List[Relay], exit_relay: Relay, flow: Flow) -> List[float]:
        """Compute probability of each guard leading to this exit"""
        # Simplified Tor routing probability
        # In production, would consider:
        # - Bandwidth weights
        # - Family restrictions
        # - AS-level restrictions
        # - Guard stability
        
        weights = []
        for guard in guards:
            # Base weight on bandwidth
            weight = guard.bandwidth or 1000
            
            # Check family restrictions
            if guard.family and exit_relay.id in guard.family:
                weight = 0  # Can't be in same family
            
            # Check AS restrictions (simplified)
            if guard.asn and exit_relay.asn and guard.asn == exit_relay.asn:
                weight *= 0.1  # Prefer different AS
            
            weights.append(weight)
        
        # Normalize to probabilities
        total = sum(weights)
        if total == 0:
            return [1.0 / len(guards)] * len(guards)
        
        return [w / total for w in weights]
    
    async def get_top_guards(self, limit: int = 10) -> List[Tuple[GuardEstimate, Relay]]:
        """Get top guard estimates by posterior probability"""
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(GuardEstimate)
                .order_by(GuardEstimate.posterior_probability.desc())
                .limit(limit)
            )
            estimates = list(result.scalars().all())
            
            # Load relay data
            guards_with_estimates = []
            for estimate in estimates:
                relay_result = await db.execute(
                    select(Relay).where(Relay.id == estimate.guard_fingerprint)
                )
                relay = relay_result.scalar_one_or_none()
                if relay:
                    guards_with_estimates.append((estimate, relay))
            
            return guards_with_estimates
    
    async def monte_carlo_sample(self, exit_relay: Relay, n_samples: int = None) -> Dict[str, float]:
        """Monte Carlo sampling of possible guard nodes"""
        if n_samples is None:
            n_samples = settings.MONTE_CARLO_SAMPLES
        
        async with AsyncSessionLocal() as db:
            guard_result = await db.execute(
                select(Relay).where(
                    Relay.is_guard == True,
                    Relay.is_valid == True
                )
            )
            guards = list(guard_result.scalars().all())
            
            if not guards:
                return {}
            
            # Compute weights
            weights = []
            for guard in guards:
                weight = guard.bandwidth or 1000
                if guard.family and exit_relay.id in guard.family:
                    weight = 0
                weights.append(weight)
            
            total = sum(weights)
            if total == 0:
                probs = [1.0 / len(guards)] * len(guards)
            else:
                probs = [w / total for w in weights]
            
            # Sample
            samples = np.random.choice(len(guards), size=n_samples, p=probs)
            counts = np.bincount(samples, minlength=len(guards))
            
            # Return probabilities
            guard_probs = {}
            for i, guard in enumerate(guards):
                guard_probs[guard.id] = float(counts[i] / n_samples)
            
            return guard_probs

