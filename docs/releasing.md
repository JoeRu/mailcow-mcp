# Releasing a version

For maintainers.

1. Set the version in `pyproject.toml`, run `uv lock`, and change it in `README.md`, `SECURITY.md`, `docs/pilot.md`, `deploy/docker-compose.mailcow-mcp.yml` and `deploy/docker-compose.without-gate.yml`. A test compares them.
2. Replace "not released yet" in `CHANGELOG.md` by the date. The section becomes the text of the release.
3. If mailcow has a new release: test with it, and change the version in the README and the version and checksum in section 1.1 of the [pilot](pilot.md).
4. Run all tests on the commit that you want to release, including those for which the CI has no mailcow. See [tests/mailcow](../tests/mailcow/README.md). This takes about four hours. Do not start it if a job of the host removes unused images meanwhile:

   ```bash
   tests/integration/release.sh
   ```

   It runs everything with both kinds of the add-on: with the gate, and with the unchanged Compose file of 0.3.0. The parts for contacts switch SOGo on for themselves. They pull the image of 0.4.0, need 40 GB of free disk space and 8 GB of free memory, and leave the domain `big.example` with 1,000 mailboxes in the test mailcow. **Both must pass.** An image that is published as `latest` reaches live servers with their next automatic update, often at the next weekend, without anybody looking, and many of them still have the old file. So release early in the week.

   From 0.5.0 on, also try the gate of the version before with the new add-on, and the reverse. Installations can have such a mix until their next update. The ports and answers of the gate may be added to, but not changed.
5. When the CI has passed on `main`, push the tag, such as `v0.1.0`. The CI builds and scans the images, publishes them, and creates the release.
6. **After the first version only:** make the package public. GitHub creates it as private, and nobody else can fetch it then. On the page of the package: **Package settings**, **Change visibility**, **Public**. Check it without being signed in: `docker logout ghcr.io`, then `docker pull ghcr.io/joeru/mailcow-mcp:0.1.0`.

**If a job fails,** choose **Re-run failed jobs**, never **Re-run all jobs**. A version is published once: the job `unpublished` stops a second run as soon as the image or the release exists. If the image itself is wrong, make a new version.
