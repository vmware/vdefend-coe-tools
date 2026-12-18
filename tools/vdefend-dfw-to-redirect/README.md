# DFW-to-Redirect-Clone.ps1

**Version:** 2.1.0

Copies a Distributed Firewall (DFW) Security Policy and its rules into a **Redirection Policy** that
points to a **Service Chain**, all on the same NSX Manager.

## Purpose

The primary use case is **migrating from a 3rd party firewall to vDefend DFW** in environments where
Service Insertion is used to redirect traffic to the 3rd party firewall device.

During such a migration, the DFW rules that replace the 3rd party firewall's policy are built in a DFW
Security Policy. This script clones that Security Policy into a Redirection Policy on the Service Chain
that sends traffic to the 3rd party device. Every cloned rule is created with the action
`DO_NOT_REDIRECT`, so traffic matching those rules is no longer redirected to the 3rd party firewall and
is handled by vDefend DFW instead.

Because the cloned redirection rules mirror the DFW rules, an admin can switch redirection off for exactly
the traffic that DFW now covers, programmatically and without rebuilding the match criteria by hand. The
rules are created disabled, so you control when each one takes effect by reviewing and enabling it in NSX.

## What it does

For the Security Policy given in `-SourcePolicy`, the script:

1. Finds the Service Chain named in `-ServiceChain`.
2. Reads the Security Policy and its user-created rules. System-owned, default and system-created rules
   are ignored.
3. Creates a Redirection Policy in the same domain:
   - **Name:** `migrated-<SourcePolicy>-<ServiceChain>`
   - **Redirect to:** the Service Chain
   - **Sequence number:** 10 higher than the highest redirection policy sequence number already in the domain
   - **Rules:** every rule is converted to a `RedirectionRule` with action `DO_NOT_REDIRECT`
     and `disabled = true`. Nothing is redirected until you review and enable the rules in NSX.
4. Asks for confirmation (`Y`) before creating each policy.

A redirection policy with the same name that already exists is skipped, so the script is safe to re-run.

Groups and services used by the rules are referenced as-is. They live in the same NSX Manager, so
nothing needs to be copied. Context profiles (L7) are not supported; see
[Notes and limitations](#notes-and-limitations).

## Requirements

- PowerShell 7.0 or later (uses `-SkipCertificateCheck` and `-Authentication Basic`).
- Network access over HTTPS (443) to the NSX Manager.
- An NSX account that can read Security Policies and Service Chains and create Redirection Policies
  (for example, Enterprise Admin).
- An NSX Local Manager. Global Manager is not supported.
- A Service Chain that already exists in NSX.

## Parameters

| Parameter | Required | Default | Description |
| --- | --- | --- | --- |
| `-NsxManager` | Yes | | FQDN or IP of the NSX Manager. |
| `-Credential` | No | prompt | `PSCredential` for the NSX Manager. Prompted for (password masked) if omitted. |
| `-Domain` | No | `default` | NSX domain ID containing the Security Policy and the new Redirection Policy. |
| `-ServiceChain` | Yes | | Display name of the Service Chain to redirect to. |
| `-SourcePolicy` | Yes | | Display name of the Security Policy to copy. |
| `-LogFileOutput` | No | `migrator.log` | Path of the log file. |
| `-StopOnError` | No | `$true` | Pause after an API error so it can be reviewed. |
| `-VerboseOutput` | No | off | Print the method, URI and body of every PATCH/POST call. |

## Usage

```powershell
.\DFW-to-Redirect-Clone.ps1 `
    -NsxManager nsx.example.com `
    -SourcePolicy "App-Tier-Policy" -ServiceChain "Partner-Chain-1"
```

You are prompted for the credentials. To avoid the prompt (for example in automation), pass a
`PSCredential` built from a protected source:

```powershell
$cred = Import-Clixml .\nsx.cred    # created earlier with: Get-Credential | Export-Clixml .\nsx.cred
.\DFW-to-Redirect-Clone.ps1 `
    -NsxManager nsx.example.com -Credential $cred -Domain "my-domain" `
    -SourcePolicy "App-Tier-Policy" -ServiceChain "Partner-Chain-1" -VerboseOutput
```

When the script starts it shows a disclaimer. Choose **Accept** to continue.

## Output and logging

Progress is printed to the console. Every action, the answer to each confirmation prompt and any API
errors (with the request body) are appended to the log file (`migrator.log` by default).

## Notes and limitations

- **L7 rules and context profiles are not supported.** Service Insertion Redirection policies do not
  support Layer 7 App IDs or context profiles. Only the L4 details of each rule (sources, destinations,
  services/ports, scope and so on) are copied.
- Rules are created **disabled** with **DO_NOT_REDIRECT**. Review them in NSX and change the action and
  enabled state when you are ready to redirect traffic.
- Only the policy named exactly in `-SourcePolicy` is copied. Run the script once per policy.
- The script skips TLS certificate validation so it works with the self-signed certificates NSX Manager
  ships with.
- Passwords are never accepted as plain text. The credential is a `PSCredential` object, so it stays out of
  shell history and process command lines. `Export-Clixml` credential files are encrypted with Windows
  DPAPI and can only be read by the same user on the same machine. On Linux/macOS they are not encrypted,
  so use `Microsoft.PowerShell.SecretManagement` there.
- The script stops with exit code 1 if the Service Chain or Security Policy cannot be found.

## Changes in 2.1.0

- Uses a single NSX Manager (`-NsxManager`, `-Credential`, `-Domain`) instead of separate source and
  destination parameters.
- Credentials are a `PSCredential`; plain-text username and password parameters were removed.
- Global Manager options were removed. Only Local Manager is supported.
- Added the disclaimer prompt, `-VerboseOutput`, and a failed-PATCH check so errors are no longer reported
  as successes.
- Fixed duplicate `migrated-` prefixes when using multiple service chains and sequence number collisions.

## Disclaimer

The Software is provided "as is" without warranty of any kind, either express or implied. Use at your own risk.
