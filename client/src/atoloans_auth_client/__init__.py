"""
Atoloans access-token checks for services.

    from atoloans_auth_client import TokenVerifier, Principal, AuthError, AuthUnavailable
    from atoloans_auth_client import ServiceTokenSource         # calling another service
    from atoloans_auth_client.fastapi import Authenticated, ActingDealer, ActingStaff   # needs fastapi installed

See verifier.py for exactly what a token must satisfy.
"""
from atoloans_auth_client.tokens import ServiceTokenError, ServiceTokenSource
from atoloans_auth_client.verifier import AuthError, AuthUnavailable, Principal, TokenVerifier

__all__ = ["AuthError", "AuthUnavailable", "Principal", "ServiceTokenError", "ServiceTokenSource", "TokenVerifier"]
__version__ = "0.4.0"
