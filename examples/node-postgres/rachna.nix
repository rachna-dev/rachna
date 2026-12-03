# A Node server plus Postgres, both inside the VM, both reachable from the
# host on 127.0.0.1 — no root needed (port forwarding relays over vsock, not
# a host network device).
{
  environment.packages = [
    "nodejs-slim_24"
    "postgresql_16"
  ];

  # Start both with `rachna run dev` (runs in the guest, in /workspace).
  entrypoints = {
    dev = "sh /workspace/start.sh";
  };

  # host 127.0.0.1:3000 -> guest 127.0.0.1:3000  (the Node server)
  # host 127.0.0.1:5432 -> guest 127.0.0.1:5432 (Postgres)
  ports = [
    {
      guest = 3000;
      host = 3000;
    }
    {
      guest = 5432;
      host = 5432;
    }
  ];

  tier = "none";
  profile = "development";
}
