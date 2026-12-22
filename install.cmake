if(UNIX)
    SET(CMAKE_INSTALL_PREFIX /usr)
    install(TARGETS smithproxy smithproxy-cftar smithproxy-cli DESTINATION bin)
    install(FILES etc/fwmark-policy-rule.py DESTINATION libexec/smithproxy)
    if(TARGET smithproxy-networkd)
        install(TARGETS smithproxy-networkd DESTINATION bin COMPONENT networkd)
        install(FILES etc/service/systemd/sx-networkd-host.service
                      etc/service/systemd/sx-networkd@.service
                DESTINATION /usr/lib/systemd/system COMPONENT networkd)
        # Opt-in example: installation must not silently replace the existing network service.
        install(FILES etc/service/systemd/sx-core@.networkd.service
                DESTINATION share/smithproxy/networkd COMPONENT networkd)
    endif()
    install(FILES man/smithproxy.1 DESTINATION share/man/man1)
    install(FILES man/smithproxy-cftar.1 DESTINATION share/man/man1)
    install(FILES man/smithproxy-cli.1 DESTINATION share/man/man1)
    install(FILES man/smithproxy.cfg.5 DESTINATION share/man/man5)
    install(FILES man/smithproxy-mitm.7 DESTINATION share/man/man7)
    install(FILES
            man/smithproxy-policy.7
            man/smithproxy-capture.7
            man/smithproxy-topology.7
            DESTINATION share/man/man7)
    install_native_config_if_no_legacy(
            ${SMITHPROXY_DEFAULT_CFTAR} /etc/smithproxy
            smithproxy.cftar smithproxy.cfg)
    install_if_not_exists(etc/apparmor/usr.bin.smithproxy /etc/apparmor.d/)

    install_if_not_exists(etc/logrotate.d/smithproxy /etc/logrotate.d)

    install(FILES etc/smithproxy.startup.sh DESTINATION bin
            PERMISSIONS
            OWNER_READ OWNER_WRITE OWNER_EXECUTE
            GROUP_READ GROUP_EXECUTE
            WORLD_READ WORLD_EXECUTE
            RENAME sx_network
            )
    install(FILES etc/service/systemd/sx-core@.service DESTINATION /usr/lib/systemd/system
            PERMISSIONS
            OWNER_READ OWNER_WRITE GROUP_READ WORLD_READ)

    install(FILES etc/service/systemd/sx-network@.service DESTINATION /usr/lib/systemd/system
            PERMISSIONS
            OWNER_READ OWNER_WRITE GROUP_READ WORLD_READ)

    install(FILES
            etc/service/systemd/sx-network-check@.service
            etc/service/systemd/sx-network-check@.timer
            DESTINATION /usr/lib/systemd/system
            PERMISSIONS
            OWNER_READ OWNER_WRITE GROUP_READ WORLD_READ)


    install(FILES etc/smithproxy_cli.sh DESTINATION bin
            PERMISSIONS
            OWNER_READ OWNER_WRITE OWNER_EXECUTE
            GROUP_READ GROUP_EXECUTE
            WORLD_READ WORLD_EXECUTE
            RENAME sx_cli
            )

    install(FILES tools/sx_certinfo_ca DESTINATION bin
            PERMISSIONS
            OWNER_READ OWNER_WRITE OWNER_EXECUTE
            GROUP_READ GROUP_EXECUTE
            WORLD_READ WORLD_EXECUTE
            )

    install(FILES tools/sx_certinfo_portal DESTINATION bin
            PERMISSIONS
            OWNER_READ OWNER_WRITE OWNER_EXECUTE
            GROUP_READ GROUP_EXECUTE
            WORLD_READ WORLD_EXECUTE
    )

    install(FILES tools/sx_download_ctlog DESTINATION bin
            PERMISSIONS
            OWNER_READ OWNER_WRITE OWNER_EXECUTE
            GROUP_READ GROUP_EXECUTE
            WORLD_READ WORLD_EXECUTE
            )

    install(FILES tools/sx_download_ca_bundle DESTINATION bin
            PERMISSIONS
            OWNER_READ OWNER_WRITE OWNER_EXECUTE
            GROUP_READ GROUP_EXECUTE
            WORLD_READ WORLD_EXECUTE
            )

    install(FILES man/TESTING_README.txt DESTINATION share/smithproxy/docs)

    # Preserve notices for the QPACK code statically linked into smithproxy.
    install(FILES
            src/ext/ls-qpack/LICENSE.ls-qpack
            src/ext/ls-qpack/LICENSE.xxhash
            DESTINATION share/smithproxy/docs/licenses)

    # Optional dissector for synthetic plaintext QUIC records in PCAP/GRE.
    install(FILES
            tools/wireshark/spquic.lua
            tools/wireshark/README.md
            DESTINATION share/smithproxy/wireshark)

    # install infra/
    file(GLOB infra_py "src/infra/*.py")
    install(FILES ${infra_py} DESTINATION share/smithproxy/infra)

    install(DIRECTORY src/infra/sslca DESTINATION share/smithproxy/infra
            PATTERN "__pycache__" EXCLUDE
            PATTERN "*.pyc" EXCLUDE)

    file(GLOB sslca_makecerts "src/infra/sslca/make*.py")
    install(FILES ${sslca_makecerts} DESTINATION share/smithproxy/infra/sslca
            PERMISSIONS
            OWNER_READ OWNER_WRITE OWNER_EXECUTE
            GROUP_READ GROUP_EXECUTE
            WORLD_READ WORLD_EXECUTE
            )



    install(FILES src/infra/sslca/makecerts.py DESTINATION bin
            PERMISSIONS
            OWNER_READ OWNER_WRITE OWNER_EXECUTE
            GROUP_READ GROUP_EXECUTE
            WORLD_READ WORLD_EXECUTE
            RENAME sx_regencerts
            )


    # portal installation
    install(FILES src/infra/sslca/makeportalcert.py DESTINATION bin
            PERMISSIONS
            OWNER_READ OWNER_WRITE OWNER_EXECUTE
            GROUP_READ GROUP_EXECUTE
            WORLD_READ WORLD_EXECUTE
            RENAME sx_autoportalcert
            )





    create_dir("/var/log/smithproxy/")
    create_dir("/var/smithproxy/data/")

    install(CODE "MESSAGE(\" +----------------------------------------------------------------------------------------+\")")
    install(CODE "MESSAGE(\" | Installation complete!                                                                 |\")")
    install(CODE "MESSAGE(\" +----------------------------------------------------------------------------------------+\")")

endif()
