-- Account unlink is a narrowly scoped Hub operation; it needs DELETE but no UPDATE.
GRANT DELETE ON TABLE public."FederatedIdentity" TO virki_hub, virki_runtime;
