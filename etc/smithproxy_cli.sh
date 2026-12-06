#!/bin/sh

# Compatibility command name for existing operators and package scripts.
# Authentication and transport are owned entirely by smithproxy-cli.
exec smithproxy-cli "$@"
