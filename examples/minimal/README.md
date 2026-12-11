# minimal

```sh
cd examples/minimal
rachna start          # the guest image is downloaded once by the installer;
                      # declared packages install inside the guest at the first
                      # start, then it drops you into the guest shell
rachna exec "rg --version"   # from another terminal, or after `exit` in the shell
rachna stop
```

Or skip the copy: `rachna init --template minimal` writes this example into
the current directory.
