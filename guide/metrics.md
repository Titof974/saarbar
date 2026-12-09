# Metrics

The Prometheus metrics the server exposes, and the Grafana dashboards that read them.

`GET /metrics` serves Prometheus metrics, under `saarbar_`: per branch the vulnerabilities
by severity, when the last check succeeded and how many failed since; per feed whether its
last reading worked and when; the threats by confirmed and known exploited; the articles by
state, the packages they report indexed and when the inventories were last reconciled with them; the current threats per branch by maturity and impact, those newly HIGH, and the
threats by the quality of their evidence; the chunks embedded and what is left to embed; the
threat graph's size and freshness; and, counted since the start, the
checks, the requests to a model (by task) with how long they took and the tokens they used,
what a spent budget deferred, the questions retrieved for, the research campaigns, the
embedding requests and the searches by meaning, the messages sent and
their failures, the feed readings, the matchings of inventories against the articles
already read and the requests.  Labels
name a branch, a feed or a status, never an advisory or a user.

Give a Prometheus server `auth.metrics_token`, accepted by
`/metrics` and nowhere else.

```yaml
scrape_configs:
  - job_name: saarbar
    authorization: {credentials_file: /etc/prometheus/saarbar.token}
    static_configs: [{targets: ["saarbar.internal.example.org:8080"]}]
```

Some alerts it makes possible: `saarbar_feed_up == 0` for an hour (a feed no longer read),
`saarbar_branch_failed_checks > 3`, `time() - saarbar_branch_last_success_timestamp_seconds >
2 * 86400`, and `increase(saarbar_notifications_total{result="failed"}[1h]) > 0`.

## Grafana

`grafana/dashboards/` holds five dashboards over the metrics
above: platform health (feeds, checks, notifications, requests, indexing lag), threat
intelligence (threats, their quality, the articles), exposure and maturity (maturity and
impact, newly HIGH threats, vulnerabilities per branch), AI and research (the models' requests,
tokens, latency and budget, retrieval, embeddings, research) and the knowledge graph (its
size, freshness, orphans and queries).  Each asks which Prometheus data source to read.
Import them by hand, or provision them: mount `grafana/provisioning/saarbar.yaml` under
`/etc/grafana/provisioning/dashboards/` and `grafana/dashboards/` at
`/var/lib/grafana/dashboards/saarbar`.  Grafana is not needed for anything else.
