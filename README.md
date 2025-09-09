# Security Architecture Cheat Sheet

Comprehensive guide to enterprise security architecture principles, zero trust implementation, defense in depth strategies, threat modeling, and secure design patterns for distributed systems.

---

## Table of Contents
- [Security Architecture Fundamentals](#security-architecture-fundamentals)
- [Zero Trust Architecture](#zero-trust-architecture)
- [Defense in Depth](#defense-in-depth)
- [Threat Modeling](#threat-modeling)
- [Secure by Design](#secure-by-design)
- [Identity & Access Management](#identity--access-management)
- [Data Protection](#data-protection)
- [Security Monitoring](#security-monitoring)

---

## Security Architecture Fundamentals

### CIA Triad & Security Principles

| Principle | Definition | Implementation |
|-----------|------------|----------------|
| **Confidentiality** | Information accessible only to authorized users | Encryption, access controls, data classification |
| **Integrity** | Data accuracy and completeness protection | Digital signatures, checksums, version control |
| **Availability** | Services accessible when needed | Redundancy, failover, DDoS protection |
| **Authentication** | Verify identity of users/systems | Multi-factor auth, certificates, biometrics |
| **Authorization** | Grant appropriate permissions | RBAC, ABAC, least privilege |
| **Non-repudiation** | Prevent denial of actions | Digital signatures, audit logs |

### Security Architecture Layers

```python
# Security architecture implementation layers
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from enum import Enum
import hashlib
import jwt
import time
import secrets
from cryptography.fernet import Fernet

class SecurityLayer(Enum):
    NETWORK = "network"
    APPLICATION = "application"
    DATA = "data"
    IDENTITY = "identity"
    DEVICE = "device"
    PHYSICAL = "physical"

@dataclass
class SecurityPolicy:
    name: str
    layer: SecurityLayer
    rules: List[Dict[str, Any]]
    enforcement_points: List[str]
    compliance_requirements: List[str]

class SecurityArchitecture:
    """Enterprise security architecture framework"""
    
    def __init__(self):
        self.policies: Dict[SecurityLayer, List[SecurityPolicy]] = {}
        self.security_controls = {}
        self.threat_landscape = {}
        self.compliance_frameworks = []
    
    def register_policy(self, policy: SecurityPolicy):
        """Register security policy for specific layer"""
        if policy.layer not in self.policies:
            self.policies[policy.layer] = []
        self.policies[policy.layer].append(policy)
    
    def evaluate_security_posture(self) -> Dict[str, Any]:
        """Evaluate overall security posture"""
        posture = {
            "coverage": {},
            "gaps": [],
            "recommendations": []
        }
        
        for layer in SecurityLayer:
            layer_policies = self.policies.get(layer, [])
            posture["coverage"][layer.value] = len(layer_policies)
            
            if len(layer_policies) == 0:
                posture["gaps"].append(f"No policies defined for {layer.value} layer")
        
        return posture

# Network Security Layer
class NetworkSecurityManager:
    """Network layer security controls"""
    
    def __init__(self):
        self.firewall_rules = []
        self.network_segments = {}
        self.monitoring_points = []
    
    def configure_network_segmentation(self, segments: Dict[str, Dict]):
        """Configure network micro-segmentation"""
        self.network_segments = segments
        
        # Example segmentation rules
        dmz_config = {
            "allowed_protocols": ["HTTPS", "HTTP"],
            "allowed_ports": [80, 443],
            "source_restrictions": ["0.0.0.0/0"],
            "destination_restrictions": ["internal_networks"]
        }
        
        internal_config = {
            "allowed_protocols": ["HTTPS", "SSH", "ICMP"],
            "allowed_ports": [22, 443, 8080],
            "source_restrictions": ["internal_networks", "management_network"],
            "destination_restrictions": ["internal_networks"]
        }
    
    def implement_zero_trust_network(self):
        """Implement zero trust network principles"""
        zero_trust_rules = [
            {
                "name": "verify_every_connection",
                "action": "authenticate_and_authorize",
                "scope": "all_network_traffic"
            },
            {
                "name": "least_privilege_access",
                "action": "minimal_required_permissions",
                "scope": "network_resources"
            },
            {
                "name": "continuous_monitoring",
                "action": "monitor_and_log",
                "scope": "all_network_activity"
            }
        ]
        
        return zero_trust_rules

# Application Security Layer
class ApplicationSecurityManager:
    """Application layer security controls"""
    
    def __init__(self):
        self.security_headers = {}
        self.input_validation_rules = {}
        self.authentication_config = {}
    
    def configure_security_headers(self):
        """Configure secure HTTP headers"""
        self.security_headers = {
            # Prevent clickjacking
            "X-Frame-Options": "DENY",
            
            # Enable XSS protection
            "X-XSS-Protection": "1; mode=block",
            
            # Prevent MIME type sniffing
            "X-Content-Type-Options": "nosniff",
            
            # Enforce HTTPS
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
            
            # Content Security Policy
            "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'",
            
            # Referrer policy
            "Referrer-Policy": "strict-origin-when-cross-origin",
            
            # Permissions policy
            "Permissions-Policy": "geolocation=(), microphone=(), camera=()"
        }
    
    def implement_input_validation(self):
        """Implement comprehensive input validation"""
        validation_rules = {
            "email": {
                "pattern": r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$",
                "max_length": 255,
                "sanitization": "html_escape"
            },
            "password": {
                "min_length": 12,
                "complexity": ["uppercase", "lowercase", "digits", "special"],
                "blacklist": ["password", "123456", "admin"]
            },
            "sql_injection_prevention": {
                "use_parameterized_queries": True,
                "escape_special_characters": True,
                "whitelist_allowed_characters": True
            }
        }
        
        return validation_rules

# Data Security Layer
class DataSecurityManager:
    """Data protection and encryption management"""
    
    def __init__(self):
        self.encryption_keys = {}
        self.data_classification = {}
        self.access_policies = {}
    
    def classify_data(self, data_types: Dict[str, str]):
        """Implement data classification"""
        classifications = {
            "public": {
                "encryption_required": False,
                "access_restrictions": None,
                "retention_policy": "indefinite"
            },
            "internal": {
                "encryption_required": True,
                "access_restrictions": "employee_only",
                "retention_policy": "7_years"
            },
            "confidential": {
                "encryption_required": True,
                "access_restrictions": "need_to_know",
                "retention_policy": "10_years"
            },
            "restricted": {
                "encryption_required": True,
                "access_restrictions": "executive_only",
                "retention_policy": "legal_hold"
            }
        }
        
        self.data_classification = classifications
        return classifications
    
    def implement_encryption_at_rest(self, data_classification: str) -> Dict[str, Any]:
        """Implement encryption based on data classification"""
        if data_classification in ["confidential", "restricted"]:
            return {
                "algorithm": "AES-256-GCM",
                "key_rotation": "monthly",
                "key_management": "hardware_security_module",
                "compliance": ["FIPS-140-2", "Common Criteria"]
            }
        elif data_classification == "internal":
            return {
                "algorithm": "AES-256-CBC",
                "key_rotation": "quarterly", 
                "key_management": "key_vault",
                "compliance": ["FIPS-140-2"]
            }
        else:
            return {"encryption": "not_required"}
    
    def implement_encryption_in_transit(self) -> Dict[str, Any]:
        """Configure encryption in transit"""
        return {
            "tls_version": "1.3",
            "cipher_suites": [
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
                "TLS_AES_128_GCM_SHA256"
            ],
            "certificate_validation": "strict",
            "hsts_enabled": True,
            "certificate_transparency": True
        }

# Practical security implementation examples
class SecureApplicationFramework:
    """Framework for building secure applications"""
    
    def __init__(self):
        self.crypto_key = Fernet.generate_key()
        self.cipher_suite = Fernet(self.crypto_key)
        self.session_manager = SessionManager()
        self.access_control = AccessControlManager()
    
    def secure_password_handling(self, password: str) -> str:
        """Secure password hashing with salt"""
        # Generate random salt
        salt = secrets.token_hex(16)
        
        # Hash password with salt using scrypt (memory-hard function)
        import scrypt
        hashed = scrypt.hash(password.encode(), salt.encode(), N=16384, r=8, p=1, buflen=32)
        
        # Store salt and hash together
        return f"{salt}:{hashed.hex()}"
    
    def verify_password(self, password: str, stored_hash: str) -> bool:
        """Verify password against stored hash"""
        try:
            salt, hash_hex = stored_hash.split(':')
            stored_hash_bytes = bytes.fromhex(hash_hex)
            
            import scrypt
            computed_hash = scrypt.hash(password.encode(), salt.encode(), N=16384, r=8, p=1, buflen=32)
            
            return computed_hash == stored_hash_bytes
        except Exception:
            return False
    
    def secure_data_encryption(self, sensitive_data: str) -> str:
        """Encrypt sensitive data"""
        encrypted_data = self.cipher_suite.encrypt(sensitive_data.encode())
        return encrypted_data.decode()
    
    def secure_data_decryption(self, encrypted_data: str) -> str:
        """Decrypt sensitive data"""
        decrypted_data = self.cipher_suite.decrypt(encrypted_data.encode())
        return decrypted_data.decode()
    
    def generate_secure_token(self, payload: Dict[str, Any], expiry_hours: int = 24) -> str:
        """Generate secure JWT token"""
        payload['exp'] = time.time() + (expiry_hours * 3600)
        payload['iat'] = time.time()
        payload['jti'] = secrets.token_urlsafe(16)  # Unique token ID
        
        secret_key = secrets.token_urlsafe(32)
        token = jwt.encode(payload, secret_key, algorithm='HS256')
        
        return token

class SessionManager:
    """Secure session management"""
    
    def __init__(self):
        self.sessions = {}
        self.session_timeout = 1800  # 30 minutes
    
    def create_session(self, user_id: str) -> str:
        """Create secure session"""
        session_id = secrets.token_urlsafe(32)
        
        session_data = {
            "user_id": user_id,
            "created_at": time.time(),
            "last_activity": time.time(),
            "ip_address": self._get_client_ip(),
            "user_agent": self._get_user_agent(),
            "csrf_token": secrets.token_urlsafe(16)
        }
        
        self.sessions[session_id] = session_data
        return session_id
    
    def validate_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Validate and refresh session"""
        if session_id not in self.sessions:
            return None
        
        session = self.sessions[session_id]
        current_time = time.time()
        
        # Check timeout
        if current_time - session["last_activity"] > self.session_timeout:
            del self.sessions[session_id]
            return None
        
        # Update last activity
        session["last_activity"] = current_time
        
        return session
    
    def destroy_session(self, session_id: str):
        """Securely destroy session"""
        if session_id in self.sessions:
            del self.sessions[session_id]
    
    def _get_client_ip(self) -> str:
        # In practice, extract from HTTP request
        return "192.168.1.100"
    
    def _get_user_agent(self) -> str:
        # In practice, extract from HTTP request
        return "Mozilla/5.0..."

class AccessControlManager:
    """Role-based and attribute-based access control"""
    
    def __init__(self):
        self.roles = {}
        self.permissions = {}
        self.user_roles = {}
        self.resource_policies = {}
    
    def define_role(self, role_name: str, permissions: List[str]):
        """Define role with associated permissions"""
        self.roles[role_name] = permissions
    
    def assign_role(self, user_id: str, role_name: str):
        """Assign role to user"""
        if user_id not in self.user_roles:
            self.user_roles[user_id] = []
        
        if role_name not in self.user_roles[user_id]:
            self.user_roles[user_id].append(role_name)
    
    def check_permission(self, user_id: str, resource: str, action: str) -> bool:
        """Check if user has permission for action on resource"""
        user_permissions = self._get_user_permissions(user_id)
        required_permission = f"{resource}:{action}"
        
        return required_permission in user_permissions
    
    def _get_user_permissions(self, user_id: str) -> List[str]:
        """Get all permissions for user based on roles"""
        permissions = []
        user_roles = self.user_roles.get(user_id, [])
        
        for role in user_roles:
            role_permissions = self.roles.get(role, [])
            permissions.extend(role_permissions)
        
        return list(set(permissions))  # Remove duplicates
    
    def implement_abac_policy(self, resource: str, policy: Dict[str, Any]):
        """Implement Attribute-Based Access Control policy"""
        self.resource_policies[resource] = policy
    
    def evaluate_abac_policy(self, user_attributes: Dict[str, Any], 
                           resource: str, action: str) -> bool:
        """Evaluate ABAC policy"""
        policy = self.resource_policies.get(resource)
        if not policy:
            return False
        
        # Example ABAC evaluation logic
        required_department = policy.get("required_department")
        if required_department and user_attributes.get("department") != required_department:
            return False
        
        required_clearance_level = policy.get("required_clearance_level", 0)
        if user_attributes.get("clearance_level", 0) < required_clearance_level:
            return False
        
        time_restrictions = policy.get("time_restrictions")
        if time_restrictions:
            current_hour = time.localtime().tm_hour
            if not (time_restrictions["start_hour"] <= current_hour <= time_restrictions["end_hour"]):
                return False
        
        return True
```

---

## Zero Trust Architecture

### Zero Trust Implementation

```python
# Zero Trust Architecture implementation
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass
from enum import Enum
import json
import hashlib

class TrustLevel(Enum):
    UNTRUSTED = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

@dataclass
class SecurityContext:
    user_id: str
    device_id: str
    location: str
    network: str
    timestamp: float
    trust_score: float
    risk_factors: List[str]

class ZeroTrustPolicy:
    """Zero Trust policy engine"""
    
    def __init__(self):
        self.policies = {}
        self.risk_engine = RiskEngine()
        self.device_trust = DeviceTrustManager()
        self.identity_verifier = IdentityVerifier()
    
    def evaluate_access_request(self, context: SecurityContext, 
                              resource: str, action: str) -> Tuple[bool, str]:
        """Evaluate access request using Zero Trust principles"""
        
        # Step 1: Verify identity
        identity_verified = self.identity_verifier.verify_identity(context.user_id)
        if not identity_verified:
            return False, "Identity verification failed"
        
        # Step 2: Assess device trust
        device_trust_level = self.device_trust.assess_device(context.device_id)
        if device_trust_level == TrustLevel.UNTRUSTED:
            return False, "Device not trusted"
        
        # Step 3: Calculate risk score
        risk_score = self.risk_engine.calculate_risk(context)
        
        # Step 4: Apply contextual policies
        policy_result = self._evaluate_policies(context, resource, action, risk_score)
        
        # Step 5: Make access decision
        if policy_result["allow"] and risk_score < policy_result["max_risk_threshold"]:
            return True, "Access granted"
        else:
            return False, f"Access denied: {policy_result['reason']}"
    
    def _evaluate_policies(self, context: SecurityContext, resource: str, 
                         action: str, risk_score: float) -> Dict[str, Any]:
        """Evaluate Zero Trust policies"""
        
        # Example policy evaluation logic
        base_policy = {
            "allow": True,
            "max_risk_threshold": 0.7,
            "reason": "Policy evaluation passed",
            "required_controls": []
        }
        
        # Location-based policy
        if context.location not in ["office", "home", "approved_location"]:
            base_policy["max_risk_threshold"] = 0.3  # Stricter for unknown locations
            base_policy["required_controls"].append("mfa")
        
        # Time-based policy
        import time
        current_hour = time.localtime().tm_hour
        if not (8 <= current_hour <= 18):  # Outside business hours
            base_policy["max_risk_threshold"] = 0.4
            base_policy["required_controls"].append("manager_approval")
        
        # Resource sensitivity policy
        if resource.startswith("confidential/"):
            base_policy["max_risk_threshold"] = 0.2
            base_policy["required_controls"].extend(["mfa", "privileged_access_approval"])
        
        return base_policy

class RiskEngine:
    """Risk assessment engine for Zero Trust"""
    
    def __init__(self):
        self.risk_factors = {
            "new_device": 0.3,
            "new_location": 0.4,
            "suspicious_login_pattern": 0.6,
            "failed_authentication_attempts": 0.5,
            "anomalous_data_access": 0.7,
            "privileged_account": 0.2,
            "external_network": 0.4
        }
    
    def calculate_risk(self, context: SecurityContext) -> float:
        """Calculate risk score based on context"""
        risk_score = 0.0
        
        # Base risk factors from context
        for factor in context.risk_factors:
            risk_score += self.risk_factors.get(factor, 0.1)
        
        # Location-based risk
        if context.location == "unknown":
            risk_score += 0.4
        elif context.location == "foreign_country":
            risk_score += 0.6
        
        # Time-based risk
        import time
        current_hour = time.localtime().tm_hour
        if current_hour < 6 or current_hour > 22:  # Unusual hours
            risk_score += 0.2
        
        # Network-based risk
        if "public_wifi" in context.network:
            risk_score += 0.3
        elif "tor_network" in context.network:
            risk_score += 0.8
        
        # Normalize to 0-1 scale
        return min(risk_score, 1.0)

class DeviceTrustManager:
    """Manage device trust levels"""
    
    def __init__(self):
        self.device_registry = {}
        self.trust_criteria = {
            "enrollment_status": 0.3,
            "compliance_status": 0.25,
            "security_patch_level": 0.2,
            "endpoint_protection": 0.15,
            "usage_patterns": 0.1
        }
    
    def assess_device(self, device_id: str) -> TrustLevel:
        """Assess device trust level"""
        device_info = self.device_registry.get(device_id, {})
        
        if not device_info:
            return TrustLevel.UNTRUSTED
        
        trust_score = 0.0
        
        # Check enrollment
        if device_info.get("enrolled"):
            trust_score += self.trust_criteria["enrollment_status"]
        
        # Check compliance
        if device_info.get("compliant"):
            trust_score += self.trust_criteria["compliance_status"]
        
        # Check security patches
        patch_level = device_info.get("patch_level", 0)
        if patch_level > 0.8:
            trust_score += self.trust_criteria["security_patch_level"]
        
        # Check endpoint protection
        if device_info.get("endpoint_protection_enabled"):
            trust_score += self.trust_criteria["endpoint_protection"]
        
        # Determine trust level
        if trust_score >= 0.8:
            return TrustLevel.HIGH
        elif trust_score >= 0.6:
            return TrustLevel.MEDIUM
        elif trust_score >= 0.4:
            return TrustLevel.LOW
        else:
            return TrustLevel.UNTRUSTED
    
    def register_device(self, device_id: str, device_info: Dict[str, Any]):
        """Register device in trust registry"""
        self.device_registry[device_id] = device_info

class IdentityVerifier:
    """Identity verification for Zero Trust"""
    
    def __init__(self):
        self.identity_providers = []
        self.verification_methods = {}
    
    def verify_identity(self, user_id: str) -> bool:
        """Verify user identity using multiple factors"""
        verification_score = 0.0
        
        # Multi-factor authentication check
        mfa_verified = self._check_mfa(user_id)
        if mfa_verified:
            verification_score += 0.5
        
        # Biometric verification
        biometric_verified = self._check_biometric(user_id)
        if biometric_verified:
            verification_score += 0.3
        
        # Behavioral analysis
        behavioral_verified = self._check_behavioral_patterns(user_id)
        if behavioral_verified:
            verification_score += 0.2
        
        return verification_score >= 0.8
    
    def _check_mfa(self, user_id: str) -> bool:
        # Simulate MFA verification
        return True
    
    def _check_biometric(self, user_id: str) -> bool:
        # Simulate biometric verification
        return True
    
    def _check_behavioral_patterns(self, user_id: str) -> bool:
        # Simulate behavioral analysis
        return True

# Continuous authentication and monitoring
class ContinuousAuthenticationMonitor:
    """Monitor user behavior for continuous authentication"""
    
    def __init__(self):
        self.behavioral_baselines = {}
        self.anomaly_threshold = 0.7
        self.monitoring_active = True
    
    def establish_baseline(self, user_id: str, behavioral_data: Dict[str, Any]):
        """Establish behavioral baseline for user"""
        self.behavioral_baselines[user_id] = behavioral_data
    
    def analyze_current_behavior(self, user_id: str, 
                               current_behavior: Dict[str, Any]) -> float:
        """Analyze current behavior against baseline"""
        baseline = self.behavioral_baselines.get(user_id)
        if not baseline:
            return 1.0  # High anomaly score for unknown user
        
        anomaly_score = 0.0
        
        # Analyze typing patterns
        typing_speed_diff = abs(current_behavior.get("typing_speed", 0) - 
                              baseline.get("typing_speed", 0))
        if typing_speed_diff > 20:  # 20 WPM difference
            anomaly_score += 0.3
        
        # Analyze mouse movement patterns
        mouse_patterns = current_behavior.get("mouse_patterns", {})
        baseline_mouse = baseline.get("mouse_patterns", {})
        
        if abs(mouse_patterns.get("avg_velocity", 0) - 
               baseline_mouse.get("avg_velocity", 0)) > 50:
            anomaly_score += 0.2
        
        # Analyze application usage patterns
        current_apps = set(current_behavior.get("applications", []))
        baseline_apps = set(baseline.get("applications", []))
        
        app_similarity = len(current_apps & baseline_apps) / len(current_apps | baseline_apps)
        if app_similarity < 0.5:
            anomaly_score += 0.3
        
        # Analyze access patterns
        access_time_diff = abs(current_behavior.get("access_time", 0) - 
                              baseline.get("typical_access_time", 0))
        if access_time_diff > 4:  # 4 hour difference
            anomaly_score += 0.2
        
        return min(anomaly_score, 1.0)
    
    def trigger_reauthentication(self, user_id: str, anomaly_score: float) -> bool:
        """Determine if reauthentication is required"""
        return anomaly_score > self.anomaly_threshold

# Example Zero Trust implementation
async def demonstrate_zero_trust():
    """Demonstrate Zero Trust architecture"""
    
    # Initialize Zero Trust components
    zt_policy = ZeroTrustPolicy()
    continuous_monitor = ContinuousAuthenticationMonitor()
    
    # Register a trusted device
    device_trust = zt_policy.device_trust
    device_trust.register_device("device-123", {
        "enrolled": True,
        "compliant": True,
        "patch_level": 0.9,
        "endpoint_protection_enabled": True,
        "device_type": "corporate_laptop"
    })
    
    # Create security context for access request
    security_context = SecurityContext(
        user_id="user-456",
        device_id="device-123",
        location="office",
        network="corporate_network",
        timestamp=time.time(),
        trust_score=0.8,
        risk_factors=["privileged_account"]
    )
    
    # Evaluate access request
    access_granted, reason = zt_policy.evaluate_access_request(
        security_context,
        "confidential/financial_data",
        "read"
    )
    
    print(f"Access decision: {access_granted}")
    print(f"Reason: {reason}")
    
    # Continuous monitoring
    current_behavior = {
        "typing_speed": 45,
        "mouse_patterns": {"avg_velocity": 120},
        "applications": ["excel", "outlook", "browser"],
        "access_time": 14  # 2 PM
    }
    
    anomaly_score = continuous_monitor.analyze_current_behavior(
        "user-456", 
        current_behavior
    )
    
    if continuous_monitor.trigger_reauthentication("user-456", anomaly_score):
        print("Reauthentication required due to behavioral anomaly")
    else:
        print("Behavioral patterns normal, continuing session")

if __name__ == "__main__":
    import asyncio
    asyncio.run(demonstrate_zero_trust())
```

---

## Defense in Depth

### Multi-Layer Security Implementation

```python
# Defense in Depth implementation
class DefenseInDepthArchitecture:
    """Multi-layered security architecture"""
    
    def __init__(self):
        self.security_layers = {}
        self.control_effectiveness = {}
        self.threat_vectors = {}
    
    def implement_perimeter_defense(self):
        """Layer 1: Perimeter security controls"""
        perimeter_controls = {
            "firewall": {
                "type": "next_generation_firewall",
                "features": ["deep_packet_inspection", "intrusion_prevention", "application_awareness"],
                "rules": self._configure_firewall_rules()
            },
            "ddos_protection": {
                "type": "cloud_based",
                "capacity": "100_gbps",
                "detection_methods": ["rate_limiting", "behavior_analysis", "geo_blocking"]
            },
            "web_application_firewall": {
                "type": "cloud_waf",
                "protection": ["owasp_top10", "custom_rules", "rate_limiting"],
                "learning_mode": True
            }
        }
        
        self.security_layers["perimeter"] = perimeter_controls
        return perimeter_controls
    
    def implement_network_security(self):
        """Layer 2: Network security controls"""
        network_controls = {
            "network_segmentation": {
                "type": "micro_segmentation",
                "zones": ["dmz", "internal", "management", "guest"],
                "isolation_rules": self._configure_network_isolation()
            },
            "intrusion_detection": {
                "type": "network_ids",
                "detection_methods": ["signature_based", "anomaly_based", "behavioral"],
                "response_actions": ["alert", "block", "quarantine"]
            },
            "vpn_security": {
                "type": "ztna_vpn",
                "protocols": ["ipsec", "ssl_vpn"],
                "authentication": ["certificate", "mfa", "device_trust"]
            }
        }
        
        self.security_layers["network"] = network_controls
        return network_controls
    
    def implement_endpoint_security(self):
        """Layer 3: Endpoint security controls"""
        endpoint_controls = {
            "endpoint_protection": {
                "type": "next_gen_antivirus",
                "features": ["real_time_protection", "behavioral_analysis", "machine_learning"],
                "coverage": ["workstations", "servers", "mobile_devices"]
            },
            "device_management": {
                "type": "unified_endpoint_management",
                "capabilities": ["device_enrollment", "policy_enforcement", "compliance_monitoring"],
                "platforms": ["windows", "macos", "ios", "android"]
            },
            "data_loss_prevention": {
                "type": "endpoint_dlp",
                "protection_methods": ["content_inspection", "context_analysis", "user_behavior"],
                "actions": ["block", "encrypt", "alert", "quarantine"]
            }
        }
        
        self.security_layers["endpoint"] = endpoint_controls
        return endpoint_controls
    
    def implement_application_security(self):
        """Layer 4: Application security controls"""
        app_controls = {
            "secure_coding": {
                "practices": ["input_validation", "output_encoding", "parameterized_queries"],
                "testing": ["sast", "dast", "iast", "penetration_testing"],
                "training": ["secure_development_lifecycle", "owasp_guidelines"]
            },
            "runtime_protection": {
                "type": "rasp",
                "capabilities": ["real_time_monitoring", "attack_blocking", "vulnerability_shielding"],
                "integration": ["application_layer", "runtime_environment"]
            },
            "api_security": {
                "protection": ["authentication", "authorization", "rate_limiting", "input_validation"],
                "monitoring": ["api_traffic_analysis", "anomaly_detection", "threat_intelligence"],
                "standards": ["oauth2", "openapi", "api_gateway"]
            }
        }
        
        self.security_layers["application"] = app_controls
        return app_controls
    
    def implement_data_security(self):
        """Layer 5: Data security controls"""
        data_controls = {
            "encryption": {
                "at_rest": {
                    "algorithm": "AES-256-GCM",
                    "key_management": "hsm_based",
                    "scope": ["databases", "file_systems", "backups"]
                },
                "in_transit": {
                    "protocols": ["tls_1.3", "ipsec"],
                    "certificate_management": "automated_rotation",
                    "scope": ["api_communications", "database_connections", "file_transfers"]
                },
                "in_use": {
                    "technology": "homomorphic_encryption",
                    "use_cases": ["confidential_computing", "secure_multiparty_computation"]
                }
            },
            "access_controls": {
                "model": "attribute_based_access_control",
                "features": ["fine_grained_permissions", "dynamic_authorization", "policy_engine"],
                "audit": ["access_logging", "permission_reviews", "compliance_reporting"]
            },
            "data_governance": {
                "classification": ["public", "internal", "confidential", "restricted"],
                "lifecycle_management": ["retention_policies", "deletion_schedules", "archival_rules"],
                "privacy_controls": ["data_anonymization", "pseudonymization", "consent_management"]
            }
        }
        
        self.security_layers["data"] = data_controls
        return data_controls
    
    def _configure_firewall_rules(self) -> List[Dict]:
        """Configure comprehensive firewall rules"""
        return [
            {
                "rule_id": "deny_all_inbound",
                "action": "deny",
                "direction": "inbound",
                "source": "any",
                "destination": "internal_networks",
                "priority": 1000
            },
            {
                "rule_id": "allow_https_inbound",
                "action": "allow",
                "direction": "inbound",
                "source": "any",
                "destination": "dmz",
                "protocol": "tcp",
                "port": 443,
                "priority": 100
            },
            {
                "rule_id": "allow_internal_communication",
                "action": "allow",
                "direction": "any",
                "source": "internal_networks",
                "destination": "internal_networks",
                "priority": 200
            }
        ]
    
    def _configure_network_isolation(self) -> Dict:
        """Configure network isolation rules"""
        return {
            "dmz_to_internal": "deny_all",
            "internal_to_dmz": "allow_specific_ports",
            "guest_to_internal": "deny_all",
            "management_isolation": "separate_vlan"
        }
    
    def assess_defense_effectiveness(self, threat_vector: str) -> float:
        """Assess effectiveness of layered defenses against specific threat"""
        effectiveness_scores = {
            "external_attack": 0.95,  # Multiple perimeter defenses
            "insider_threat": 0.75,   # Relies more on internal controls
            "malware": 0.90,          # Strong endpoint and network protection
            "data_breach": 0.85,      # Multiple data protection layers
            "ddos_attack": 0.95       # Strong perimeter and network defenses
        }
        
        return effectiveness_scores.get(threat_vector, 0.5)
    
    def simulate_attack_scenario(self, attack_vector: str) -> Dict[str, Any]:
        """Simulate attack to test defense layers"""
        simulation_results = {
            "attack_vector": attack_vector,
            "layers_triggered": [],
            "blocking_layer": None,
            "attack_success": False,
            "recommendations": []
        }
        
        # Simulate attack progression through layers
        if attack_vector == "web_application_attack":
            # Layer 1: Perimeter
            if self._check_waf_protection():
                simulation_results["blocking_layer"] = "web_application_firewall"
                simulation_results["layers_triggered"].append("perimeter")
                return simulation_results
            
            # Layer 2: Network
            if self._check_network_protection():
                simulation_results["blocking_layer"] = "intrusion_detection"
                simulation_results["layers_triggered"].extend(["perimeter", "network"])
                return simulation_results
            
            # Layer 3: Application
            if self._check_application_protection():
                simulation_results["blocking_layer"] = "runtime_protection"
                simulation_results["layers_triggered"].extend(["perimeter", "network", "application"])
                return simulation_results
            
            # Attack succeeded
            simulation_results["attack_success"] = True
            simulation_results["recommendations"].append("Strengthen application security controls")
        
        return simulation_results
    
    def _check_waf_protection(self) -> bool:
        # Simulate WAF effectiveness
        return True
    
    def _check_network_protection(self) -> bool:
        # Simulate network security effectiveness
        return False  # For simulation purposes
    
    def _check_application_protection(self) -> bool:
        # Simulate application security effectiveness
        return True

# Security orchestration and incident response
class SecurityOrchestration:
    """Orchestrate security controls and incident response"""
    
    def __init__(self):
        self.playbooks = {}
        self.automation_rules = {}
        self.incident_queue = []
    
    def create_incident_response_playbook(self, incident_type: str) -> Dict[str, Any]:
        """Create automated incident response playbook"""
        if incident_type == "malware_detection":
            playbook = {
                "steps": [
                    {
                        "action": "isolate_endpoint",
                        "automated": True,
                        "timeout": 60
                    },
                    {
                        "action": "collect_forensic_data",
                        "automated": True,
                        "timeout": 300
                    },
                    {
                        "action": "analyze_malware_sample",
                        "automated": False,
                        "assigned_team": "security_analysts"
                    },
                    {
                        "action": "update_security_controls",
                        "automated": True,
                        "timeout": 120
                    }
                ],
                "escalation_rules": {
                    "high_severity": "immediate_notification",
                    "critical_severity": "executive_notification"
                }
            }
        elif incident_type == "data_breach":
            playbook = {
                "steps": [
                    {
                        "action": "assess_breach_scope",
                        "automated": False,
                        "priority": "immediate"
                    },
                    {
                        "action": "contain_breach",
                        "automated": True,
                        "timeout": 300
                    },
                    {
                        "action": "notify_stakeholders",
                        "automated": True,
                        "requirements": ["legal_team", "compliance_team", "executives"]
                    },
                    {
                        "action": "regulatory_notification",
                        "automated": False,
                        "timeline": "72_hours"
                    }
                ]
            }
        
        self.playbooks[incident_type] = playbook
        return playbook
    
    def execute_automated_response(self, incident_type: str, incident_data: Dict[str, Any]):
        """Execute automated incident response"""
        playbook = self.playbooks.get(incident_type)
        if not playbook:
            return False
        
        for step in playbook["steps"]:
            if step["automated"]:
                success = self._execute_automated_action(step["action"], incident_data)
                if not success:
                    # Escalate to manual intervention
                    self._escalate_to_human(incident_type, step, incident_data)
    
    def _execute_automated_action(self, action: str, incident_data: Dict[str, Any]) -> bool:
        """Execute specific automated action"""
        if action == "isolate_endpoint":
            # Simulate endpoint isolation
            print(f"Isolating endpoint: {incident_data.get('endpoint_id')}")
            return True
        elif action == "update_security_controls":
            # Simulate security control updates
            print("Updating security controls based on threat intelligence")
            return True
        # Add more automated actions as needed
        return False
    
    def _escalate_to_human(self, incident_type: str, failed_step: Dict[str, Any], incident_data: Dict[str, Any]):
        """Escalate incident to human operators"""
        escalation = {
            "incident_type": incident_type,
            "failed_action": failed_step["action"],
            "incident_data": incident_data,
            "escalation_time": time.time(),
            "priority": "high"
        }
        
        self.incident_queue.append(escalation)
        print(f"Escalating incident {incident_type} to human operators")
```

---

*Comprehensive security architecture guide covering enterprise-level security patterns, zero trust implementation, defense in depth strategies, and practical security controls for distributed systems. Based on industry best practices and compliance frameworks.*