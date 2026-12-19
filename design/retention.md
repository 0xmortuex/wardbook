# Journal retention and recovery

Wardbook can expire original event details on an endpoint after an independent verifier has archived and signed the same segment range. The minimum window is 30 days. An administrator chooses when to run expiry. Normal collection does not schedule deletion.

The endpoint keeps recent segments, a signed manifest for each retired range, the last digest of every original frame, and source-key and evidence hashes for replay detection. It also keeps the operational records needed for bookmarks, job resumption, backup-restore authorization, control rollback and retention history. These records can contain paths and configuration information. Protect the endpoint journal, backups and archive accordingly.

New segments seal at each committed batch, with additional limits of 128 records, a UTC-day boundary or 128 MiB. Existing segments remain readable. Thirty days of local storage is a minimum age requirement. Disk usage depends on event volume, independent delivery, maintenance frequency and the size of retained operational records.

## Trust and placement

Use the existing custody verifier with its complete mirror and numbered checkpoint receipts. The retention reviewer needs read access to original archived segments and a separate signing key. The endpoint needs only public verification keys. Deploying these trust files or changing their ACLs is an operator action. [Custody deployment](checkpoint-delivery.md)

| File in the system trust directory | OpenSSH allowed-signers principal | Purpose |
|---|---|---|
| checkpoint_allowed_signers | wardbook-owner | Verify the independent custody receipt. Use the verifier's checkpoint public key. |
| retention_allowed_signers | wardbook-retention | Authorize expiry of a reviewed range. Provision an independent retention-reviewer key. |

Use **/etc/wardbook/trust** on Linux or **Wardbook\trust** under the native Windows Program Files directory. The Linux files and their path are root-owned and protected against group and other writes. On Windows the helper checks ownership, write permissions and redirection. Preserve historical public keys required by existing manifests. Readers and the collector need access to the public files and the system OpenSSH client even when disconnected from the verifier.

## Prepare and approve a range

On the verifier, start at segment 1 for the first range. For subsequent ranges, start at the endpoint's **expired_segments** count plus one. The example variable names are placeholders for private local paths.

~~~powershell
python -I -B -m wardbook verify $Journal
python -I -B -m wardbook retention-prepare $Vault $Package --first 1 --days 30 --limit 64 --checkpoint-signers $CheckpointSigners
~~~

Preparation reads the private mirror and verifies its signed receipt chain. For every candidate segment, both its latest ingestion time and the verifier's checkpoint time must be older than the cutoff. The newest signed segment is kept live. Zero eligible segments produces no package. Preparation writes a new directory with manifest.json, checkpoint.json and the checkpoint signature. The manifest lists original file hashes, sequence boundaries, seals, the predecessor digest and the digest of the compact continuity index.

The retention reviewer checks the stream identity, eligible dates, range, archive availability and recovery access. Sign the manifest on the reviewer's machine and convey the four package files over the approved private transfer route.

~~~powershell
ssh-keygen -Y sign -f $RetentionKey -n wardbook-retention-v1 "$Package/manifest.json"
$digest = (Get-FileHash "$Package/manifest.json" -Algorithm SHA256).Hash.ToLowerInvariant()
~~~

## Apply and query

The following is an explicit endpoint maintenance operation. Supply the reviewed digest through a trusted channel. Allow space to stage the continuity index alongside the originals. Source keys take 100 bytes per event in the index, plus 32 bytes per seal and the retained operational payloads.

~~~powershell
python -I -B -m wardbook retention-apply $Journal $Package --approve $digest
python -I -B -m wardbook verify $Journal
python -I -B -m wardbook query $Journal retention
~~~

The endpoint checks both signers, the stream identity, age, local predecessor, independent checkpoint and each original segment. It reproduces the continuity index from the originals, publishes the signed range, reads it back, and releases only matching hot copies. The report gives bytes released and the index size separately. An interrupted operation can be retried with the same package and digest. An unexpected file is preserved for investigation. New collection can append after the signed boundary while the verifier is offline.

Normal queries report the local expiry boundary. Use the verifier's **mirror** directory as the journal argument to query full history under the verifier's read permissions. Time filters use source occurrence times, while retention uses ingestion and verifier times. The local coverage notice therefore carries a sequence range even for a time-filtered query. Cross-boundary correlations need the original archive.

## Rebuild or reverse

Make the private archive available to the recovery operator through a controlled read-only view or an independently restored private copy. Preserve the vault layout and receipts. The endpoint service requires no access to this location in normal operation.

~~~powershell
python -I -B -m wardbook retention-reindex $Journal $ReadOnlyVault --first 1 --approve $digest
python -I -B -m wardbook retention-restore $Journal $ReadOnlyVault --first 1 --approve $digest
~~~

Reindex reconstructs the selected index from verified original frames and publishes it only when its digest matches the signed manifest. Restore returns the original bytes to the journal, verifies their chain through the signed checkpoint, and switches readers back to those files. Restore multiple ranges newest first. The prior signed manifest and index remain in a history directory. A receipt, manifest or index by itself cannot recover an expired event's original contents. Losing both archive copies and endpoint originals is permanent data loss.

Signature checks and replay of the retained continuity index add work to journal reads and writes. The operator should measure both costs with realistic volumes. Existing checkpoints can establish historical prefix digests through the index. A full independent recheck of original historical bytes requires the archive. Machine power loss, filesystem durability and independent archival recovery still require guest validation. On Windows the directory transition requests write-through during the same-volume move. [Windows move semantics](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw)
