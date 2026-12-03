# minimal

```sh
cd examples/minimal
rachna start          # first run builds the image (~20s warm, minutes on a cold cache), then drops you into the guest shell
rachna exec "rg --version"   # from another terminal, or after `exit` in the shell
rachna stop
```
