# The browser service: Camoufox behind a small HTTP server, for Saarbar's article watch to
# read the sites that turn a plain request away.  See server.py.
# Its base is named by its digest, as the server's own Dockerfile names its bases and says why.
FROM python:3.12-slim-trixie@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

# What Firefox needs to run, and a virtual display for it: a headless browser is easier to
# tell from a person's.
RUN apt-get update && apt-get install -y --no-install-recommends \
      libgtk-3-0t64 libdbus-glib-1-2 libx11-xcb1 libxtst6 libxt6t64 libasound2t64 libpci3 \
      xvfb xauth fonts-liberation ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --uid 10002 browser
WORKDIR /app
# Every package is held to the hash scripts/pin-browser.sh found for it.  Nothing installs
# more as the service runs, so pip goes after, with the copy Python keeps to install it:
# the base brings both, and their vulnerabilities.
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt \
 && python -m pip uninstall --yes pip && rm -r /usr/local/lib/python3.12/ensurepip

# The browser and the model of the fingerprints it shows are downloaded once, into the
# image, by root, which owns where Python keeps the model; the browser goes to a folder the
# user that runs it reads and does not write.
ENV XDG_CACHE_HOME=/opt/cache
RUN python -m camoufox fetch && chmod -R a+rX /opt/cache     && mkdir -p /opt/cache/camoufox/fontconfig && chown browser /opt/cache/camoufox/fontconfig
# The one thing it writes as it runs: the fonts' configuration, made at each start.
USER browser

COPY server.py test_server.py ./
RUN python -m unittest -q test_server

EXPOSE 8099
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8099/healthz', timeout=4)"
CMD ["python", "server.py"]
