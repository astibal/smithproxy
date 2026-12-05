# Neighborhood snapshot ownership

The atomic JSON writer preserves owner, group, and Unix permission bits for an
existing regular snapshot. Temporary files begin at 0600. Data is flushed,
validated as JSON, synced, closed, and renamed in the same directory; the
containing directory is then synced. A directory-sync error is reported as an
already-published snapshot with uncertain crash durability.

An unprivileged service cannot assign a temporary inode to root. Previously,
replacing a root-owned, group-writable snapshot failed at `fchown` with `EPERM`,
even though in-place writes to that snapshot would have been allowed. The old
snapshot remained intact, but subsequent restarts loaded stale state.

On that specific permission denial, a root-owned snapshot with group write
permission may become owned by the writing service. The writer must open the
original for writing without truncation or following symlinks, verify its inode
and ownership/mode against the original metadata, and successfully retain the
original group on the temporary file. The original Unix permission bits are
then restored. Other ownership errors remain fatal. Ordinary process-owned
files retain their owner and group. As before, ACLs and extended attributes are
not copied; use ordinary Unix permissions for these snapshots.

## Deployment and remediation

Prefer provisioning `nbr-<tenant>.json` with the service's user and group, and
ensure that the service can create and rename files in the parent directory.
For a standard installation using user/group `sx`, an administrator can use:

```sh
chown sx:sx /var/smithproxy/data/nbr-default.json
chmod 0664 /var/smithproxy/data/nbr-default.json
```

Check the actual configured data directory and tenant first. Do not recursively
change ownership of unrelated data. Metadata remediation also works with the
old binary and need not truncate or rewrite the snapshot. Confirm a subsequent
save succeeds, advances the snapshot, and produces valid JSON before restarting;
changing ownership cannot recover state already lost from memory. Restoring an
archive requires a separate stop/restore/start procedure to avoid a running
writer replacing the restored file.

The error log includes the destination path and the failing operation. Owner
preservation failures identify `fchown`, requested UID/GID, and the OS error;
group-adoption, original-open, file-sync, rename, and directory-sync failures
have distinct messages.

## Focused regression tests

Build and run `sx_gtests_atomic_json`. The unprivileged tests model root owner
metadata but execute the real `fchown` syscall, test group-change failures,
reject non-writable originals, and check cleanup and publication boundaries.
The ordinary-file test checks owner, group, mode and JSON contents.

Run the same executable as root in an isolated test environment to exercise
`AtomicJson.UnprivilegedWriterHandlesRootOwnedSnapshots` with real root-owned
0664, 0644 and 0640 files. Only its fixture parent retains privileges; the writer
child clears supplementary groups and drops to UID/GID 65534. This test is
explicitly skipped when the runner cannot prepare root-owned fixtures. The
metadata-model tests are explicitly skipped for a root runner, so run both ways.
