# Switching from sx_network

1. Keep a recoverable archive copy and a management path outside the test
   traffic. Use the same CFtar path for Core and the following commands.
2. Run `smithproxy-network-config --migration-preview ARCHIVE` and review
   listener settings, selected interfaces, exclusions and routes. Translate
   unsupported shell expressions manually. Legacy scoped rules must be
   reviewed before deploying a single configuration.
3. Run `smithproxy-network-config --migrate-config ARCHIVE` and then
   `smithproxy-network-config --validate ARCHIVE`. Migration preserves the
   original startup document and leaves activation disabled. An existing
   valid network document is preserved. Validation does not touch the kernel.
4. Stop legacy interception and its check timer before activating the new
   backend. Use the single smithproxy.service from the NetworkD build.
   Activate through the [network editor](networkd.md) and verify events,
   routes and packet delivery. Do not leave an unprotected forwarding interval
   during cutover. Use a maintenance window with traffic isolated.
5. For rollback stop Core first, verify owned state was released, then restore
   the saved configuration and previous service setup before admitting traffic.
