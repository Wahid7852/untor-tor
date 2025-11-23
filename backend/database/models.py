"""
SQLAlchemy database models
"""
from sqlalchemy import Column, Integer, String, Float, DateTime, Boolean, Text, ForeignKey, JSON, Index
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from database.connection import Base
import uuid


class User(Base):
    """User model for authentication"""
    __tablename__ = "users"
    
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    username = Column(String, unique=True, nullable=False, index=True)
    email = Column(String, unique=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    full_name = Column(String)
    role = Column(String, default="analyst")  # administrator, analyst, viewer
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    last_login = Column(DateTime(timezone=True))
    
    # Relationships
    audit_logs = relationship("AuditLog", back_populates="user")


class AuditLog(Base):
    """Audit log for tracking user actions"""
    __tablename__ = "audit_logs"
    
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), nullable=True)
    username = Column(String, nullable=False)
    endpoint = Column(String, nullable=False)
    method = Column(String, nullable=False)
    status_code = Column(Integer)
    ip_address = Column(String)
    user_agent = Column(Text)
    duration = Column(Float)  # seconds
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    
    # Relationships
    user = relationship("User", back_populates="audit_logs")
    
    __table_args__ = (
        Index('idx_audit_user_time', 'user_id', 'timestamp'),
        Index('idx_audit_endpoint', 'endpoint', 'timestamp'),
    )


class AnalysisSession(Base):
    """Analysis session for grouping related analyses"""
    __tablename__ = "analysis_sessions"
    
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, nullable=False)
    description = Column(Text)
    created_by = Column(String, ForeignKey("users.id"), nullable=False)
    status = Column(String, default="active")  # active, completed, archived
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    
    # Relationships
    flows = relationship("Flow", back_populates="session")
    results = relationship("AnalysisResult", back_populates="session")


class Flow(Base):
    """Network flow extracted from PCAP"""
    __tablename__ = "flows"
    
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    src_ip = Column(String, nullable=False, index=True)
    dst_ip = Column(String, nullable=False, index=True)
    src_port = Column(Integer, nullable=False)
    dst_port = Column(Integer, nullable=False)
    protocol = Column(String, nullable=False)
    
    # Timing features
    start_time = Column(DateTime(timezone=True), nullable=False, index=True)
    end_time = Column(DateTime(timezone=True), nullable=False)
    duration = Column(Float)
    packet_count = Column(Integer)
    byte_count = Column(Integer)
    
    # Extracted features
    iat_mean = Column(Float)
    iat_std = Column(Float)
    iat_min = Column(Float)
    iat_max = Column(Float)
    burst_count = Column(Integer)
    burst_duration = Column(Float)
    throughput_mean = Column(Float)
    throughput_peak = Column(Float)
    tcp_timestamp_mean = Column(Float)
    tcp_timestamp_std = Column(Float)
    entropy_score = Column(Float)
    
    # Metadata
    arp_mac = Column(String)
    asn = Column(Integer)
    as_name = Column(String)
    
    # ML prediction
    is_tor_predicted = Column(Boolean, default=False)
    tor_confidence = Column(Float)
    
    # Side-channel analysis
    probable_same_device = Column(Boolean, default=False)
    device_correlation_score = Column(Float)
    os_fingerprint = Column(JSON)  # OS fingerprint data
    side_channel_metadata = Column(JSON)  # Full side-channel analysis results
    
    # Analysis results
    matched_exit_id = Column(String, ForeignKey("relays.id"))
    guard_estimate_id = Column(String, ForeignKey("guard_estimates.id"))
    session_id = Column(String, ForeignKey("analysis_sessions.id"))
    
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    
    # Relationships
    matched_exit = relationship("Relay", foreign_keys=[matched_exit_id])
    guard_estimate = relationship("GuardEstimate", back_populates="flows")
    session = relationship("AnalysisSession", back_populates="flows")
    
    __table_args__ = (
        Index('idx_flow_5tuple', 'src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol'),
        Index('idx_flow_time', 'start_time', 'end_time'),
    )


class Relay(Base):
    """Tor relay information"""
    __tablename__ = "relays"
    
    id = Column(String, primary_key=True)  # Fingerprint
    nickname = Column(String)
    ip_address = Column(String, nullable=False, index=True)
    port = Column(Integer)
    
    # Flags
    is_guard = Column(Boolean, default=False, index=True)
    is_exit = Column(Boolean, default=False, index=True)
    is_middle = Column(Boolean, default=False)
    is_hsdir = Column(Boolean, default=False)
    is_v2dir = Column(Boolean, default=False)
    is_stable = Column(Boolean, default=False)
    is_fast = Column(Boolean, default=False)
    is_valid = Column(Boolean, default=False)
    
    # Characteristics
    bandwidth = Column(Integer)  # bytes/sec
    uptime = Column(Integer)  # seconds
    first_seen = Column(DateTime(timezone=True))
    last_seen = Column(DateTime(timezone=True), index=True)
    
    # Network info
    asn = Column(Integer)
    as_name = Column(String)
    country = Column(String)
    
    # Family
    family = Column(Text)  # JSON array of fingerprints
    
    # Behavior profile
    timing_profile = Column(JSON)  # Stored timing characteristics
    burst_rhythm = Column(JSON)
    latency_history = Column(JSON)
    
    # Metadata
    consensus_weight = Column(Integer)
    consensus_data = Column(JSON)  # Full consensus data
    
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    
    __table_args__ = (
        Index('idx_relay_flags', 'is_guard', 'is_exit', 'is_middle'),
        Index('idx_relay_active', 'last_seen', 'is_valid'),
    )


class GuardEstimate(Base):
    """Guard node probability estimates"""
    __tablename__ = "guard_estimates"
    
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    guard_fingerprint = Column(String, ForeignKey("relays.id"), nullable=False, index=True)
    guard_relay = relationship("Relay", foreign_keys=[guard_fingerprint])
    
    # Probability scores
    prior_probability = Column(Float)
    posterior_probability = Column(Float)
    confidence = Column(Float)
    
    # Evidence
    supporting_flows_count = Column(Integer, default=0)
    matched_exits = Column(JSON)  # List of exit fingerprints
    correlation_scores = Column(JSON)
    
    # Bayesian parameters
    alpha = Column(Float, default=1.0)
    beta = Column(Float, default=1.0)
    
    # Metadata
    first_observed = Column(DateTime(timezone=True))
    last_updated = Column(DateTime(timezone=True), onupdate=func.now())
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    
    # Relationships
    flows = relationship("Flow", back_populates="guard_estimate")


class AnalysisResult(Base):
    """Complete analysis result for a flow or session"""
    __tablename__ = "analysis_results"
    
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    flow_id = Column(String, ForeignKey("flows.id"), nullable=False, index=True)
    
    # Detected path
    guard_fingerprint = Column(String, ForeignKey("relays.id"))
    middle_fingerprint = Column(String, ForeignKey("relays.id"))
    exit_fingerprint = Column(String, ForeignKey("relays.id"), nullable=False)
    
    # Scores
    exit_match_score = Column(Float)
    path_confidence = Column(Float)
    guard_confidence = Column(Float)
    
    # Path reconstruction details
    path_reasoning = Column(JSON)
    alternative_paths = Column(JSON)
    monte_carlo_samples = Column(JSON)
    
    # Timing correlation
    dtw_distance = Column(Float)
    timing_correlation = Column(Float)
    
    # Side-channel attribution
    device_attribution_confidence = Column(Float)
    side_channel_correlation = Column(JSON)  # Device correlation details
    
    # Metadata
    analysis_timestamp = Column(DateTime(timezone=True), server_default=func.now())
    session_id = Column(String, ForeignKey("analysis_sessions.id"))
    
    # Relationships
    flow = relationship("Flow", foreign_keys=[flow_id])
    guard_relay = relationship("Relay", foreign_keys=[guard_fingerprint])
    middle_relay = relationship("Relay", foreign_keys=[middle_fingerprint])
    exit_relay = relationship("Relay", foreign_keys=[exit_fingerprint])
    session = relationship("AnalysisSession", back_populates="results")

