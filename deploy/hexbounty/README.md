# HexBounty deployment

Run `bash deploy/hexbounty/scripts/init-env.sh` from the repository root, then edit the generated private environment file for your model endpoint and local paths.

Run `bash deploy/hexbounty/scripts/start.sh` to build and start the Compose project. Follow the preflight output for required host configuration. The default browser endpoint is https://127.0.0.1:8543.

Host SSH and worker integrations require separately configured credentials and explicit authorization. Keep environment files, keys, and backups outside Git.
