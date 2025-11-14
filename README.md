# Vault Proxy with AppRole Authentication

A simple Python proxy for HashiCorp Vault that adds AppRole authentication support for applications that don't natively support it.

## Overview

This proxy sits between your application and HashiCorp Vault, intercepting token creation requests and using AppRole authentication to create tokens. This allows applications that only support token-based authentication to benefit from the security of AppRole authentication.

## Features

- **AppRole Authentication**: Automatically authenticates to Vault using AppRole credentials
- **Token Interception**: Intercepts token creation requests and creates tokens using AppRole
- **HTTPS Support**: Supports secure connections to HashiCorp Vault
- **Localhost Binding**: Configurable to only accept connections from localhost for security
- **Request Proxying**: Proxies all other Vault API requests transparently
- **Token Caching**: Caches the AppRole token to minimize authentication requests
- **Namespace Support**: Full support for `X-Vault-Namespace` header (Vault Enterprise)

## Requirements

- Python 3.7+
- HashiCorp Vault with AppRole authentication enabled
- AppRole credentials (Role ID and Secret ID)

## Installation

1. Clone or download this repository

2. Install dependencies:
```bash
pip install -r requirements.txt
```

## Configuration

The proxy is configured via environment variables:

### Required Variables

- `VAULT_ADDR`: The address of your Vault server (e.g., `https://vault.example.com:8200`)
- `VAULT_ROLE_ID`: Your AppRole Role ID
- `VAULT_SECRET_ID`: Your AppRole Secret ID

### Optional Variables

- `VAULT_NAMESPACE`: Default Vault namespace for Vault Enterprise (default: none/root namespace)
- `PROXY_HOST`: Host to bind the proxy server to (default: `127.0.0.1`)
- `PROXY_PORT`: Port to run the proxy on (default: `8100`)
- `VAULT_SKIP_VERIFY`: Skip SSL certificate verification (default: `false`, use only for development)

### Using Environment Variables

Create a `.env` file from the example:

```bash
cp .env.example .env
```

Edit `.env` with your configuration:

```bash
VAULT_ADDR=https://vault.example.com:8200
VAULT_ROLE_ID=your-role-id-here
VAULT_SECRET_ID=your-secret-id-here
# VAULT_NAMESPACE=my-namespace  # Optional: for Vault Enterprise
```

Then export the variables:

```bash
# Linux/Mac
export $(cat .env | xargs)

# Windows PowerShell
Get-Content .env | ForEach-Object { 
    $name, $value = $_.split('=')
    Set-Content env:\$name $value
}
```

Or set them directly:

```bash
# Linux/Mac
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_ROLE_ID=your-role-id
export VAULT_SECRET_ID=your-secret-id

# Windows PowerShell
$env:VAULT_ADDR="https://vault.example.com:8200"
$env:VAULT_ROLE_ID="your-role-id"
$env:VAULT_SECRET_ID="your-secret-id"
```

## Usage

### Starting the Proxy

```bash
python vault_proxy.py
```

The proxy will start on `http://127.0.0.1:8100` by default.

### Configuring Your Application

Point your application to use the proxy instead of connecting directly to Vault:

```bash
# Instead of
VAULT_ADDR=https://vault.example.com:8200

# Use
VAULT_ADDR=http://127.0.0.1:8100
```

Your application can now use any token (or even an invalid token) - the proxy will automatically use AppRole authentication behind the scenes.

### Health Check

The proxy provides a health check endpoint:

```bash
curl http://127.0.0.1:8100/health
```

## How It Works

1. Your application makes a request to the proxy (thinking it's Vault)
2. The proxy intercepts the request
3. If it's a token creation request, the proxy:
   - Authenticates to Vault using AppRole credentials
   - Creates a token using the AppRole token
   - Returns the token to your application
4. For other requests, the proxy:
   - Authenticates to Vault using AppRole (if not already authenticated)
   - Forwards the request to Vault with the AppRole token
   - Returns the response to your application

## Security Considerations

- **Localhost Only**: By default, the proxy only accepts connections from localhost (`127.0.0.1`). This prevents external access.
- **No TLS on Proxy**: The proxy itself doesn't use TLS since it's intended for localhost communication only.
- **Credential Storage**: Store your AppRole credentials securely (environment variables, secret management, etc.)
- **Secret ID Rotation**: Consider using response-wrapped Secret IDs and rotating them regularly
- **Production Use**: For production, ensure the proxy runs with minimal privileges and proper isolation

## Troubleshooting

### Authentication Fails

- Verify your `VAULT_ROLE_ID` and `VAULT_SECRET_ID` are correct
- Check that the AppRole is properly configured in Vault
- Verify network connectivity to Vault

### SSL Certificate Errors

If you're using self-signed certificates in development, you can skip verification:

```bash
export VAULT_SKIP_VERIFY=true
```

**Warning**: Never use this in production!

### Connection Refused

- Ensure the proxy is running
- Check that `PROXY_HOST` and `PROXY_PORT` are configured correctly
- Verify your application is pointing to the correct proxy address

## Vault Enterprise Namespace Support

The proxy fully supports Vault Enterprise namespaces via the `X-Vault-Namespace` header. You can configure a default namespace or pass it per-request.

### Using a Default Namespace

Set the `VAULT_NAMESPACE` environment variable:

```bash
export VAULT_NAMESPACE=my-namespace
```

All requests will use this namespace unless overridden.

### Per-Request Namespace

Send the `X-Vault-Namespace` header with your requests:

```bash
curl -H "X-Vault-Namespace: my-namespace" http://127.0.0.1:8100/v1/secret/data/myapp
```

The request header always takes precedence over the environment variable.

## Example: Using with Vault CLI

```bash
# Set the Vault address to the proxy
export VAULT_ADDR=http://127.0.0.1:8100

# Optional: Set a namespace for Vault Enterprise
export VAULT_NAMESPACE=my-namespace

# Any vault command will now use AppRole authentication
vault kv get secret/myapp/config
vault kv put secret/myapp/config key=value
```

## License

MIT License - feel free to use and modify as needed.

