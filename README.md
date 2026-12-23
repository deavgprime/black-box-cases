# black-box-cases

One small Go program that models five public bug reports and counts what each way of logging leaves behind: `slog` at info, `slog` at debug, and [flightrec](https://github.com/haawklabs/flightrec), a flight recorder for `slog`.

| Case | Modeled on | What goes wrong |
|---|---|---|
| 1 | [traefik#7622](https://github.com/traefik/traefik/issues/7622) | A server with no routes returns 404 for pages that exist |
| 2 | [kiam#398](https://github.com/uswitch/kiam/issues/398) | One request in 1,000 fails with a 502 |
| 3 | [caddy#4618](https://github.com/caddyserver/caddy/issues/4618) | A request hangs and nothing is logged |
| 4 | [traefik#1244](https://github.com/traefik/traefik/issues/1244) | A background certificate renewal fails |
| 5 | [traefik#8904](https://github.com/traefik/traefik/issues/8904) | One error is logged over and over |

These are models, not the projects' own code. I chose how each one fails and what it logs, so they don't show what caused the original bugs.

## Run it

Needs Go 1.26 or newer.

```bash
go run .      # line counts for every case
go run . -v   # also print up to six of the lines flightrec wrote, without healthy completion lines
```

It takes a few seconds and makes no calls outside your machine once the module is downloaded.

## Results

| Case | info | debug | flightrec | Debug records of the failing requests flightrec kept |
|---|---:|---:|---:|---|
| 1. Wrong 404, defaults | 540 | 1,130 | 540 | 0 of 20 |
| 1b. Wrong 404, `FlushOnStatus` | 540 | 1,130 | 560 | 20 of 20 |
| 2. Rare 502 | 1,001 | 4,000 | 1,002 | 2 of 2 |
| 3. Hang, defaults | 19 | 79 | 19 | 0 of 3 |
| 3b. Hang, `InFlightAfter` | 19 | 79 | 23 | 3 of 3 |
| 4. Failed job | 61 | 240 | 62 | 2 of 2 |
| 5. Error flood | 10,000 | 10,000 | 10,000 | none logged |

Case 5 is there because flightrec doesn't help with it: it never holds back an error, so a flood needs a rate limiter.

Change a failure or remove a debug line in [`main.go`](main.go) and see what survives.

## License

[Apache 2.0](LICENSE)
