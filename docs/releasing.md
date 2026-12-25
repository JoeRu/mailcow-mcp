# Releasing a version

For maintainers.

1. Set the version in `pyproject.toml`, run `uv lock`, and change it in `README.md`, `SECURITY.md`, `docs/pilot.md` and `deploy/docker-compose.override.yml`. A test compares them.
2. Replace "not released yet" in `CHANGELOG.md` by the date. The section becomes the text of the release.
3. If mailcow has a new release: test with it, and change the version in the README and the version and checksum in section 1.1 of the [pilot](pilot.md).
4. Run all tests on the commit that you want to release, including those for which the CI has no mailcow. See [tests/mailcow](../tests/mailcow/README.md):

   ```bash
   tests/integration/run.sh
   uv run pytest -m deploy tests/integration/test_deploy.py
   MCPTEST_FORWARDING=1 uv run pytest -m deploy tests/integration/test_deploy.py
   uv run pytest -m deploy tests/integration/test_sieve_compare.py
   MCPTEST_FORWARDING=1 uv run pytest -m e2e -s --tb=short tests/integration/test_e2e.py
   ```

5. When the CI has passed on `main`, push the tag, such as `v0.1.0`. The CI builds and scans the images, publishes them, and creates the release.
6. **After the first version only:** make the package public. GitHub creates it as private, and nobody else can fetch it then. On the page of the package: **Package settings**, **Change visibility**, **Public**. Check it without being signed in: `docker logout ghcr.io`, then `docker pull ghcr.io/joeru/mailcow-mcp:0.1.0`.

**If a job fails,** choose **Re-run failed jobs**, never **Re-run all jobs**. A version is published once: the job `unpublished` stops a second run as soon as the image or the release exists. If the image itself is wrong, make a new version.
