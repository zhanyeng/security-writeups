# Bypassing a WAF with XML Entity Encoding (PortSwigger Lab Writeup)

**Lab:** SQL injection with filter bypass via XML encoding
**Category:** SQL Injection — WAF Bypass

## The Setup

This app has a stock-check feature that submits `productId` and `storeId` as XML to the backend, and the query results get shown directly in the response. That's good news for exploitation — it means a classic UNION-based injection would work, no blind techniques needed.

The catch is a Web Application Firewall sitting in front of the app. Any request containing obvious SQL injection keywords gets blocked outright with a 403 and "Attack detected." So the challenge here isn't figuring out *what* to inject — it's getting the payload past the WAF without the database refusing to run it.

## First Attempt, Blocked

Before touching the WAF at all, I confirmed `storeId` was a numeric injection point by changing its value to `1+1` and watching the returned stock count match what you'd get from `storeId=2`. That meant I could inject directly after the number, no quote needed to close a string.

The first real attempt was a standard UNION payload:

```
<storeId>1 UNION SELECT NULL</storeId>
```

Blocked immediately — 403, "Attack detected." The WAF was clearly matching on keywords like `UNION` and `SELECT`.

## Finding the Bypass

XML supports character entities — `&#x` followed by a hex code represents any character, and gets decoded back to the real character once the XML is parsed. So `&#x53;ELECT` decodes to `SELECT`.

The reason this works as a bypass comes down to *when* each layer looks at the request:

1. The WAF scans the raw request text for known attack patterns.
2. Encoded content doesn't match anything in its keyword list, so it gets waved through.
3. The application server parses the XML as a normal step — and decoding character entities is just part of parsing XML.
4. By the time the query reaches the database, it's the real, fully-decoded SQL statement.

The WAF only ever sees the disguise. The database only ever sees the real thing. That gap is the whole trick.

In practice, I didn't need to encode entire keywords — just the first letter was enough to slip past the filter:

```
&#x55;NION &#x53;ELECT NULL
```

That got a 200 back instead of a 403, and confirmed the query only needed one column.

## Narrowing Down What Triggered It

Getting past the keyword block wasn't the end of it. Pulling actual data (`username`, `password` from the `users` table) meant building a longer query, and some versions of it kept getting blocked even with `UNION`/`SELECT` encoded.

Rather than guessing, I isolated one variable at a time and watched which requests came back 200 vs 403:

- `UNION SELECT username FROM users` (encoded, standalone) → 200, worked fine.
- `UNION SELECT password FROM users` (encoded, standalone) → 200, worked fine.
- Adding a `WHERE username='administrator'` clause → 403, even with `UNION`/`SELECT` already encoded.
- Testing `WHERE username='carlos'` instead → still 403, which ruled out "administrator" being a specifically flagged word.
- Testing `WHERE 1=1` (no quoted string) → 200.

That last comparison was the key one. `FROM`, `users`, and the column names weren't the problem — the pattern the WAF was actually flagging was a quoted string being compared to a column (`column = 'value'`). Once I encoded just the two single quotes around `administrator` and left the word itself in plain text, the request went through and returned the data.

I'd initially suspected the `||` concatenation operator might be the trigger, since an earlier failed request happened to include it alongside the quotes. Encoding `||` on its own didn't fix anything, though — changing more than one thing at once had pointed me at the wrong cause. Isolating variables one at a time is what actually found it.

## Getting the Data

Encoding every character by hand is tedious, so I used Hackvertor, a Burp extension that wraps content in tags and auto-encodes it when the request is sent:

```
WHERE username=<@hex_entities>'</@hex_entities>administrator<@hex_entities>'</@hex_entities>
```

Only the two quotes get encoded; `administrator` stays as plain text, exactly matching what the isolation testing had shown. With the full UNION query built this way, the response returned the contents of the `users` table, including the administrator's password — enough to log in and solve the lab.

## What This Taught Me

The WAF wasn't just blocking a word list — it was matching at least two separate patterns: known SQL keywords, and the shape of a quoted-string comparison. Assuming a single cause after one blocked request would have sent me down the wrong path (I almost did, with the `||` symbol). Changing one thing at a time, and actually confirming each result before moving on, was what found the real trigger instead of just a plausible-looking one.

It's also a good example of why defenses placed at different layers of an application need to agree with each other: the WAF and the database were looking at two different versions of the same request, and the gap between them was exactly where the bypass lived.
