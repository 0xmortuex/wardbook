# Independent checkpoint delivery

Wardbook can submit sealed segments through an operator-provisioned authenticated filesystem share. A verifier on a separately administered machine copies them to a private mirror, verifies each proposed successor against that mirror, signs its tip, and publishes a receipt. The endpoint holds the public allowed-signers list. The signing key and private mirror belong to the verifier.

## Enroll on the verifier

Obtain the endpoint's `identity.json` independently and confirm the installation and stream UUIDs. Use new directories on the verifier. The vault and exchange must have separate access controls. The commands use example paths.

```sh
wardbook custody-enroll /trusted-enrollment/identity.json /srv/wardbook/exchange-a /private/wardbook/vault-a
wardbook custody-receive /srv/wardbook/exchange-a /private/wardbook/vault-a --key /private/keys/audit --signers /etc/wardbook/verifier_signers
wardbook custody-status /private/wardbook/vault-a --signers /etc/wardbook/verifier_signers --max-age-seconds 1800
```

Expose only the exchange to the endpoint. Require authenticated, encrypted transport through your existing share, with one identity and exchange per stream. Grant the endpoint read access to the location marker, signed receipts and submitted segments. Allow creation of staging directories, new incoming segments and removal of its own temporary files. Keep published receipts and existing submissions protected from endpoint replacement/deletion. The verifier needs read access to incoming segments, publication access to the receipts directory, and exclusive administrative control of its private vault. Incoming publication uses same-volume hard links. Both hosts need a filesystem/share supporting the stated semantics. Network shares, accounts, ACLs and signing keys are separately provisioned deployment inputs.

The verifier key uses the same `wardbook-owner` principal and `wardbook-checkpoint-v1` namespace as manual anchoring. Restrict every entry in the custody signers files, both the verifier's and the endpoint's copy, to that namespace. Use one entry per line, for example:

```text
wardbook-owner namespaces="wardbook-checkpoint-v1" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... custody-verifier
```

Never add this unattended key to the allowed-signers file used by the Windows control commands. That file must list only the control namespaces (`wardbook-config-v1,wardbook-control-v1,wardbook-control-evidence-v1,wardbook-control-receipt-v1`) on every entry. The control commands refuse a file containing an entry without that restriction, including a custody entry. `ssh-keygen -Y verify` enforces the `namespaces` option on each verification. Arrange independent periodic invocation of `custody-receive` on the verifier. Each call processes at most 64 consecutive segments. For sustained backlogs, invoke it again after successful work. Monitor `custody-status` independently. It returns exit code 2 until both the signed receipt and the latest signed endpoint heartbeat fall within the configured age. It also returns exit code 2 when the newest relevant signed endpoint record is malformed: a heartbeat whose ingestion time is missing, has no UTC offset or cannot be parsed, or a newer record without a string source or action. Its `reason` field says why. Signing and verification run only the OpenSSH client at its fixed system path: `%SystemRoot%\System32\OpenSSH\ssh-keygen.exe` on Windows, located through the OS system-directory API, and `/usr/bin/ssh-keygen` or `/bin/ssh-keygen` elsewhere. The current directory and PATH are never searched. Clock skew affects the alert. Manual deliveries can produce valid signed receipts without a service heartbeat.

## Submit from the endpoint

Add a delivery table to the signed production configuration. With a nonempty signed service section the resident coordinator submits periodically. A scheduler-only or delivery-only service can use `[service]` with `poll_seconds = 30`.

```toml
[delivery]
exchange = '\\verifier\wardbook\exchange-a'
signers = 'C:\ProgramData\Wardbook\config\verifier_allowed_signers'
interval_seconds = 900
```

From an elevated prompt:

```powershell
$data = "$env:ProgramData\Wardbook"
& "$env:ProgramFiles\Wardbook\venv\Scripts\python.exe" -I -B -m wardbook deliver "$data\journal" --config "$data\config\wardbook.toml" --config-signers "$data\config\allowed_signers"
& "$env:ProgramFiles\Wardbook\venv\Scripts\python.exe" -I -B -m wardbook service-status "$data\journal"
```

Delivery checks the signed receipt sequence, the corresponding digest in the local journal, and the previously seen acknowledgment. It compares an existing submission before accepting a retry. A completed upload means that the segment is available for independent verification. The signed segment count advances only on observing the verifier's receipt. Up to 64 segments can be staged beyond the last acknowledgment per stream. The service's heartbeat and native collectors can continue while signatures are outstanding, subject to local disk capacity.

The receiver can recover a segment committed to its mirror immediately before a crash, or republish a retained receipt after an interrupted publication. A changed submission, conflicting receipt history or invalid successor fails the operation. Preserve the affected directories for investigation. Re-enrollment creates a new, explicitly identified custody relationship. Keep independent copies of retained receipts, keys and mirror data according to the recovery plan.

To stop further submissions, remove the delivery section from a newly signed endpoint configuration and restart its coordinator. Disable the verifier's invocation separately. Existing journals, submissions and receipts remain available for verification.
