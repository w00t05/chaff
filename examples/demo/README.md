# CHAFF demo — see the guard catch a leak in 60 seconds

A self-contained Docker Compose demo: a "customer API" backend with the CHAFF
data guard inline in front of it, in **monitor mode** (logs, never blocks).

## Run it

```sh
cd examples/demo
docker compose up --build
```

That starts two containers:

- **backend** — nginx serving a canned customer list at `/customers.json`
  (stands in for any real data endpoint).
- **chaff** — the CHAFF data guard, built from this repo, proxying
  `localhost:8080` → the backend and inspecting every response.

## Pull some data through the guard

In another shell, hit two endpoints:

```sh
curl -s localhost:8080/customers.json >/dev/null   # contains a planted canary
curl -s localhost:8080/orders.json    >/dev/null   # 7 emails, over the limit
```

Every request succeeds and returns the real data — monitor mode never blocks.
Now look at what the guard saw:

```sh
docker compose logs chaff
```

You'll see incidents logged as JSON:

- **`canary_record_leak`** (from `/customers.json`) — the response contained
  `canary-decoy-7f3@example.invalid`, a fake customer that no legitimate page
  should ever return. Its presence is, by definition, a leak.
- **`bulk_data_leak`** (from `/orders.json`) — the response exposed more distinct
  identifiers (7 emails) than `max_per_response` (5) allows.

The guard checks these in priority order and reports the first that trips, so a
single response raises one incident. A third detector — **per-client scraping**
(`max_per_client` distinct identifiers accumulated across requests in the window)
— fires when one client pulls many under-the-limit responses over time; lower
`max_per_client` in `policy.yaml` and loop a paginated endpoint to see it.

## What this shows

The guard reads *responses*, not just requests — so it catches a successful data
pull (an IDOR dump, a scraper, an over-broad query) that a request-side filter or
WAF never sees. In a real deployment you'd then flip the policy to `enforce`,
where the same detections quarantine the client and route it to the honeypot
instead of logging.

> This demo runs the guard as the edge (`frontend.edge: true`) for simplicity. A
> real install (`chaff install`) runs it as a loopback sidecar behind your own
> nginx/Caddy/HAProxy and derives limits and unique canaries from learned
> traffic.
