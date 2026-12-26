# NetworkD verification scope

See [legacy mapping](networkd-legacy-parity.md) and the
[isolated tests](../tests/integration/networkd/SYSTEMD-LAB.md).
The native suite covers document validation, offline migration and recovery,
event cursors, malformed messages and staged installation. The isolated suite
covers routing and firewall ownership, real traffic and supervision by Core.
Test a complete service transition and any deployment-specific privilege drop
in a disposable VM before production cutover.
