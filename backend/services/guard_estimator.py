import numpy as np
from typing import List, Dict, Tuple
from database.models import Flow, Relay, GuardEstimate
from sqlalchemy import select
from datetime import datetime
from config.settings import settings


class GuardEstimator:
    async def update_guard_estimate(self, flow: Flow, exit_relay: Relay, correlation_score: float, db):
        guard_result = await db.execute(
            select(Relay).where(
                Relay.is_guard == True,
                Relay.is_valid == True
            ).limit(200)
        )
        guards = list(guard_result.scalars().all())
        
        if not guards:
            return
        
        guard_probs = await self._compute_guard_probabilities(guards, exit_relay, flow)
        
        pairs = list(zip(guards, guard_probs))
        pairs.sort(key=lambda gp: gp[1], reverse=True)
        top_n = min(50, len(pairs))
        top_pairs = pairs[:top_n]
        top_ids = [g.id for g, _ in top_pairs]
        existing_q = await db.execute(
            select(GuardEstimate).where(GuardEstimate.guard_fingerprint.in_(top_ids))
        )
        existing = {ge.guard_fingerprint: ge for ge in list(existing_q.scalars().all())}
        for guard, prob in top_pairs:
            ge = existing.get(guard.id)
            if ge:
                ge.alpha += correlation_score * prob
                ge.beta += correlation_score * (1 - prob)
                ge.posterior_probability = ge.alpha / (ge.alpha + ge.beta)
                ge.supporting_flows_count += 1
                ge.last_updated = datetime.utcnow()
            else:
                db.add(GuardEstimate(
                    guard_fingerprint=guard.id,
                    prior_probability=prob,
                    posterior_probability=prob,
                    confidence=correlation_score,
                    alpha=settings.BAYESIAN_ALPHA + correlation_score * prob,
                    beta=settings.BAYESIAN_BETA + correlation_score * (1 - prob),
                    supporting_flows_count=1,
                    first_observed=datetime.utcnow()
                ))
        
        await db.flush()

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
    
    async def get_top_guards(self, db, limit: int = 10) -> List[Tuple[GuardEstimate, Relay]]:
        result = await db.execute(
            select(GuardEstimate)
            .order_by(GuardEstimate.posterior_probability.desc())
            .limit(limit)
        )
        estimates = list(result.scalars().all())
        
        guards_with_estimates = []
        for estimate in estimates:
            relay_result = await db.execute(
                select(Relay).where(Relay.id == estimate.guard_fingerprint)
            )
            relay = relay_result.scalar_one_or_none()
            if relay:
                guards_with_estimates.append((estimate, relay))
        
        return guards_with_estimates
    
    async def monte_carlo_sample(self, db, exit_relay: Relay, n_samples: int | None = None) -> Dict[str, float]:
        if n_samples is None:
            n_samples = settings.MONTE_CARLO_SAMPLES
        n_samples = min(n_samples, 2000)
        
        guard_result = await db.execute(
            select(Relay).where(
                Relay.is_guard == True,
                Relay.is_valid == True
            )
        )
        guards = list(guard_result.scalars().all())
        
        if not guards:
            return {}
        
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
        
        samples = np.random.choice(len(guards), size=n_samples, p=probs)
        counts = np.bincount(samples, minlength=len(guards))
        
        guard_probs = {}
        for i, guard in enumerate(guards):
            guard_probs[guard.id] = float(counts[i] / n_samples)
        
        return guard_probs
