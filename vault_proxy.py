#!/usr/bin/env python3
"""
HashiCorp Vault Proxy with AppRole Authentication

This proxy intercepts token creation requests and uses AppRole authentication
to create tokens, enabling applications that don't support AppRole to use it.
"""

import os
import requests
import logging
from flask import Flask, request, jsonify, Response
from typing import Optional, Dict, Any
import json

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = Flask(__name__)

# Configuration
VAULT_ADDR = os.environ.get('VAULT_ADDR', 'https://127.0.0.1:8200')
VAULT_ROLE_ID = os.environ.get('VAULT_ROLE_ID')
VAULT_SECRET_ID = os.environ.get('VAULT_SECRET_ID')
VAULT_NAMESPACE = os.environ.get('VAULT_NAMESPACE')  # Optional default namespace
PROXY_HOST = os.environ.get('PROXY_HOST', '127.0.0.1')
PROXY_PORT = int(os.environ.get('PROXY_PORT', '8100'))
VAULT_SKIP_VERIFY = os.environ.get('VAULT_SKIP_VERIFY', 'false').lower() == 'true'

# Cached AppRole token (key is namespace, value is token)
_cached_tokens: Dict[str, str] = {}


class VaultProxyError(Exception):
    """Custom exception for Vault proxy errors"""
    pass


def get_namespace() -> Optional[str]:
    """
    Get the namespace from the request header or environment variable.
    Request header takes precedence over environment variable.
    """
    namespace = request.headers.get('X-Vault-Namespace')
    if not namespace:
        namespace = VAULT_NAMESPACE
    return namespace


def get_approle_token(namespace: Optional[str] = None) -> str:
    """
    Authenticate to Vault using AppRole and return a token.
    Caches the token for subsequent requests per namespace.
    
    Args:
        namespace: Optional Vault namespace for Enterprise
    """
    global _cached_tokens
    
    if not VAULT_ROLE_ID or not VAULT_SECRET_ID:
        raise VaultProxyError("VAULT_ROLE_ID and VAULT_SECRET_ID must be set")
    
    # Use namespace as cache key (empty string for no namespace)
    cache_key = namespace or ""
    
    # If we have a cached token, verify it's still valid
    if cache_key in _cached_tokens:
        try:
            verify_url = f"{VAULT_ADDR}/v1/auth/token/lookup-self"
            headers = {"X-Vault-Token": _cached_tokens[cache_key]}
            if namespace:
                headers["X-Vault-Namespace"] = namespace
            
            response = requests.get(
                verify_url,
                headers=headers,
                verify=not VAULT_SKIP_VERIFY,
                timeout=10
            )
            if response.status_code == 200:
                logger.debug(f"Using cached AppRole token for namespace: {namespace or 'root'}")
                return _cached_tokens[cache_key]
        except Exception as e:
            logger.warning(f"Cached token validation failed: {e}")
            del _cached_tokens[cache_key]
    
    # Authenticate with AppRole
    namespace_info = f" (namespace: {namespace})" if namespace else ""
    logger.info(f"Authenticating to Vault using AppRole{namespace_info}")
    auth_url = f"{VAULT_ADDR}/v1/auth/approle/login"
    auth_payload = {
        "role_id": VAULT_ROLE_ID,
        "secret_id": VAULT_SECRET_ID
    }
    
    headers = {}
    if namespace:
        headers["X-Vault-Namespace"] = namespace
    
    try:
        response = requests.post(
            auth_url,
            json=auth_payload,
            headers=headers,
            verify=not VAULT_SKIP_VERIFY,
            timeout=10
        )
        response.raise_for_status()
        
        auth_data = response.json()
        token = auth_data['auth']['client_token']
        _cached_tokens[cache_key] = token
        logger.info(f"Successfully authenticated with AppRole{namespace_info}")
        return token
        
    except requests.exceptions.RequestException as e:
        logger.error(f"Failed to authenticate with AppRole: {e}")
        raise VaultProxyError(f"AppRole authentication failed: {e}")


def create_token_from_approle(payload: Optional[Dict[str, Any]] = None, namespace: Optional[str] = None) -> Dict[str, Any]:
    """
    Create a new token using the AppRole token.
    
    Args:
        payload: Optional token creation parameters
        namespace: Optional Vault namespace for Enterprise
    """
    approle_token = get_approle_token(namespace)
    create_token_url = f"{VAULT_ADDR}/v1/auth/token/create"
    
    headers = {
        "X-Vault-Token": approle_token,
        "Content-Type": "application/json"
    }
    
    if namespace:
        headers["X-Vault-Namespace"] = namespace
    
    try:
        response = requests.post(
            create_token_url,
            headers=headers,
            json=payload or {},
            verify=not VAULT_SKIP_VERIFY,
            timeout=10
        )
        response.raise_for_status()
        return response.json()
        
    except requests.exceptions.RequestException as e:
        logger.error(f"Failed to create token: {e}")
        raise VaultProxyError(f"Token creation failed: {e}")


@app.route('/v1/auth/token/create', methods=['POST'])
@app.route('/v1/auth/token/create-orphan', methods=['POST'])
def handle_token_create():
    """
    Intercept token creation requests and use AppRole to create tokens.
    Supports X-Vault-Namespace header for Vault Enterprise.
    """
    try:
        payload = request.get_json(silent=True)
        namespace = get_namespace()
        namespace_info = f" (namespace: {namespace})" if namespace else ""
        logger.info(f"Intercepting token creation request: {request.path}{namespace_info}")
        
        token_data = create_token_from_approle(payload, namespace)
        return jsonify(token_data), 200
        
    except VaultProxyError as e:
        logger.error(f"Token creation error: {e}")
        return jsonify({
            "errors": [str(e)]
        }), 500
    except Exception as e:
        logger.error(f"Unexpected error: {e}")
        return jsonify({
            "errors": [f"Internal error: {e}"]
        }), 500


@app.route('/v1/auth/token/lookup-self', methods=['GET'])
def handle_token_lookup():
    """
    Handle token lookup requests - return the AppRole token info.
    Supports X-Vault-Namespace header for Vault Enterprise.
    """
    try:
        namespace = get_namespace()
        token = get_approle_token(namespace)
        lookup_url = f"{VAULT_ADDR}/v1/auth/token/lookup-self"
        headers = {"X-Vault-Token": token}
        
        if namespace:
            headers["X-Vault-Namespace"] = namespace
        
        response = requests.get(
            lookup_url,
            headers=headers,
            verify=not VAULT_SKIP_VERIFY,
            timeout=10
        )
        response.raise_for_status()
        
        return jsonify(response.json()), response.status_code
        
    except Exception as e:
        logger.error(f"Token lookup error: {e}")
        return jsonify({
            "errors": [str(e)]
        }), 500


@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'])
def proxy_request(path):
    """
    Proxy all other requests to Vault, adding the AppRole token.
    Supports X-Vault-Namespace header for Vault Enterprise.
    """
    try:
        namespace = get_namespace()
        token = get_approle_token(namespace)
        
        # Build the target URL
        target_url = f"{VAULT_ADDR}/v1/{path}"
        
        # Copy headers from the original request, but use our AppRole token
        headers = {key: value for key, value in request.headers if key.lower() != 'host'}
        headers['X-Vault-Token'] = token
        
        # Ensure namespace header is set if needed
        if namespace:
            headers['X-Vault-Namespace'] = namespace
        
        # Get request body if present
        data = request.get_data()
        
        namespace_info = f" (namespace: {namespace})" if namespace else ""
        logger.info(f"Proxying {request.method} request to {target_url}{namespace_info}")
        
        # Forward the request to Vault
        response = requests.request(
            method=request.method,
            url=target_url,
            headers=headers,
            data=data,
            params=request.args,
            verify=not VAULT_SKIP_VERIFY,
            timeout=30,
            allow_redirects=False
        )
        
        # Return the response
        excluded_headers = ['content-encoding', 'content-length', 'transfer-encoding', 'connection']
        response_headers = [
            (name, value) for name, value in response.headers.items()
            if name.lower() not in excluded_headers
        ]
        
        return Response(
            response.content,
            status=response.status_code,
            headers=response_headers
        )
        
    except Exception as e:
        logger.error(f"Proxy error: {e}")
        return jsonify({
            "errors": [str(e)]
        }), 500


@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    try:
        # Try to authenticate to verify configuration
        get_approle_token()
        return jsonify({
            "status": "healthy",
            "vault_addr": VAULT_ADDR
        }), 200
    except Exception as e:
        return jsonify({
            "status": "unhealthy",
            "error": str(e)
        }), 500


def main():
    """Main entry point"""
    logger.info("=" * 60)
    logger.info("Starting Vault Proxy with AppRole Authentication")
    logger.info("=" * 60)
    logger.info(f"Vault Address: {VAULT_ADDR}")
    logger.info(f"Default Namespace: {VAULT_NAMESPACE or 'None (root)'}")
    logger.info(f"Proxy listening on: {PROXY_HOST}:{PROXY_PORT}")
    logger.info(f"SSL Verification: {not VAULT_SKIP_VERIFY}")
    logger.info("=" * 60)
    
    if not VAULT_ROLE_ID or not VAULT_SECRET_ID:
        logger.error("ERROR: VAULT_ROLE_ID and VAULT_SECRET_ID must be set!")
        logger.error("Please set these environment variables before starting.")
        return 1
    
    # Verify we can authenticate before starting the server
    try:
        get_approle_token()
        logger.info("AppRole authentication successful!")
    except Exception as e:
        logger.error(f"Failed to authenticate with AppRole: {e}")
        logger.error("Please check your configuration and try again.")
        return 1
    
    app.run(host=PROXY_HOST, port=PROXY_PORT, debug=False)
    return 0


if __name__ == '__main__':
    exit(main())

