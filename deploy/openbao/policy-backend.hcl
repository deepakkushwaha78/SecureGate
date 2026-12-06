path "secret/data/securegate/ssh/*" { capabilities = ["read"] }
path "secret/data/securegate/rdp/*" { capabilities = ["read"] }
path "auth/token/revoke-self" { capabilities = ["update"] }
