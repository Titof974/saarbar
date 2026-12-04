# Roadmap

What is planned next.

Saarbar is to check container images the way it checks branches: an OCI repository takes
the place of the repository, a tag the place of the branch, and the digest the tag
resolves to the place of the commit.  A tag moves as a branch tip moves, and `revision`
already holds whichever of the two a check scanned.

Meanwhile an image is monitored from its SBOM, uploaded by the pipeline that builds it (see
[Monitoring an SBOM](checks.md#monitoring-an-sbom)).

`osv-scanner scan image`, given a tag, cannot run `docker pull`, as it needs the docker CLI and
the docker socket and grants root on the host.  Instead, the server fetches the image
itself and hands the scanner an *archive*, which is what `--archive` takes.  Until
that exists, `make selfcheck` scans the built image from the host.

`SAARBAR_IMAGE_DIGEST` is the digest of the image the container runs, and the compose file
passes it through.  The intent is to make Saarbar know the image its container is running
and so that it can run a scan on that exact image.
