# URL Detox

A local tool that removes common tracking parameters from URLs without opening links, while preserving useful parameters and possible signed URLs.

**Coltellino / ransomNews** · v0.1.0 · GPL-3.0-only

**Author:** eth (signorina37)  
**Project:** Coltellino by [ransomNews](https://ransomnews.online)  
**Copyright:** (C) 2026 eth  
**License:** GPL-3.0-only

Remove common tracking query parameters without visiting, resolving or transmitting the link. The original query encoding, parameter order, repeated keys and fragment are preserved for retained fields.

## Requirements

Python 3.9+; standard library only. No browser extension, internet access or API.

## Usage

```sh
python3 url_detox.py 'https://example.com/article?id=42&utm_source=test&fbclid=demo'
python3 url_detox.py --json < links.txt
python3 url_detox.py --remove campaign_id 'https://example.com/?campaign_id=1&id=2'
python3 -m unittest discover -v
```

The first command outputs:

```text
https://example.com/article?id=42
```

Accepts absolute HTTP(S) URLs, supplied as quoted arguments or one per stdin line. Standard output contains cleaned URLs; invalid input and warnings go to stderr (or structured status in JSON). A possible signed/authenticated URL is preserved by default; `--force` allows cleaning it but can invalidate it. Use `--remove NAME` for additional exact parameter names.

## Scope

Removes common trackers such as `utm_*`, `fbclid`, `gclid`, `msclkid`, `mc_cid` and `igshid`. Also removes exact source=chatgpt and source=chatgpt.com attribution parameters, while retaining other source values. Decodes parameter names (and attribution values) for matching only. Does not delete generic `id`, `ref`, or arbitrary parameters by default. Rejects embedded credentials and invalid/non-HTTP(S) input.

0 = processed (including preserved signed URLs); 2 = at least one invalid URL.

## Limitations

Not a phishing detector or URL safety validator. No redirect expansion, DNS inspection, shortlink resolution, fragment cleaning, nested URL decoding, or guarantees about tracking/removal safety. Signed-URL detection is heuristic; hidden identifiers and unknown trackers may remain. URL output may still contain sensitive data. Use stdin instead of URL arguments when shell history is a concern.

## License

GNU General Public License v3.0 only. See [LICENSE](LICENSE).
