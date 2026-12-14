# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `23pass-wordpress`, please **do not** open a public GitHub issue.

Instead, report it privately via:
- **Email:** [security@23pass.com.au](mailto:security@23pass.com.au)
- **GitHub Private Vulnerability Reporting:** Use the **Security → Advisories → Report a vulnerability** button on this repository.

We aim to acknowledge reports within 24 hours and provide a remediation timeline within 72 hours.

## Security Boundaries

- Store `PASS23_SECRET_KEY` in `wp-config.php` or server environment variables — never commit it to source control.
- Set `PASS23_TRUSTED_GEO_PROVIDER` to match your upstream CDN (`'cloudflare'`, `'cloudfront'`, `'gcp'`, `'vercel'`, or `'none'`) so untrusted client-forged geo headers are ignored.
- `PASS23_TRUST_FORWARDED_HOST` defaults to `false`: `X-Forwarded-Host` is only honored if it matches your configured 23Pass site hostname.
