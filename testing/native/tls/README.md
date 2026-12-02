These public, test-only credentials are copied from the PostgreSQL conformance
fixture. The CA private key was discarded there. The server certificate covers
127.0.0.1 and localhost and expires in 2056. Never use this private key outside
throwaway CI service containers.

`valkey-init.sh` installs these files in the valkey service (the same fixture as busbar-store-mysql). The conformance
case embeds this exact CA and requests verified TLS. No production trust roots
or transport exceptions are involved.
