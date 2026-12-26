# Private broker lab

Run from the source root with a NetworkD build containing Core, its helper
executables, CLI, default archive and smithproxy-cftar.

```sh
ctest --test-dir build-networkd -R networkd --output-on-failure
cd tests/integration/networkd
build=../../../build-networkd
for case in host_state cli_networking transparent bypass process blackhole_socket blackhole_proxy
do
    python3 "${case}_test.py" "$build" || exit 1
done
SX_TEST_CONNECT_ONLY=1 python3 cli_networking_test.py "$build"
SX_TEST_NO_NETWORKING=1 python3 cli_networking_test.py "$build"
SX_TEST_DIAGNOSTICS=1 python3 cli_networking_test.py "$build"
python3 migration_matrix_test.py "$build" "$build/traffic.json"
NETWORKD_MATRIX_ROUTE_CHANGE=1 python3 migration_matrix_test.py "$build" "$build/routes.json"
```

These scripts create private network namespaces. Never remove the isolation
checks. The separate redirect_test.py needs root in a disposable lab to
exercise multiple UIDs. For a service-level check use only smithproxy.service
and inspect its child processes before and after toggling network.enabled.
