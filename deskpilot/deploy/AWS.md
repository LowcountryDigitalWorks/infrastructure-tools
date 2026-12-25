# AWS deployment notes (no live secrets)

These notes describe a cloud-ready shape for DeskPilot v0.3. They do **not**
create or modify any live AWS account resources.

## Suggested layout

- Run the identity adapter and crawler from a private compute role (ECS/Fargate,
  App Runner, or a locked-down EC2 instance).
- Put an HTTPS listener (ALB or API Gateway) in front of the callback paths.
- Keep the process bound to loopback or a private subnet; do not expose the
  crawler as an open proxy.

## IAM and secrets

- Read IdP client secrets from AWS Secrets Manager or SSM Parameter Store.
- Inject them as `DESKPILOT_*_CLIENT_ID` / `DESKPILOT_*_CLIENT_SECRET`.
- Deny the task role from reading unrelated secrets.

## SSRF posture

The crawler resolves DNS and blocks loopback, RFC1918, link-local, and cloud
metadata addresses on the original URL **and** every redirect hop. Keep the
instance metadata service firewalled from the crawler process as defense in
depth (`169.254.169.254`).

## Existing hub

Do not replace the current `deskpilot-hub` ChatGPT OAuth flow. Use this package
when a commercial deployment needs Google, GitHub, or generic OIDC sign-in
plus bounded public-site research.
