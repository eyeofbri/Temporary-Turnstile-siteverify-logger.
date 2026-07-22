````md
# WordPress Turnstile Siteverify Logger

A temporary troubleshooting logger for Cloudflare Turnstile verification requests made through the WordPress HTTP API.

It records the Turnstile verification result, token length, shortened token hash, form ID, request details, and Cloudflare error codes.

## Security

This logger does **not** record:

- The raw Turnstile token
- The Cloudflare secret key

Only the token length and the first 16 characters of its SHA-256 hash are stored for comparison.

## Installation

Add the PHP code to a custom plugin, child theme, or a WordPress code-snippet manager.

Remove the logger after troubleshooting is complete.

## Choose the Log Destination

Set the following boolean near the top of the code:

```php
$turnstile_use_custom_log = true;
````

### Custom log file

```php
$turnstile_use_custom_log = true;
```

Logs are written to:

```text
/htdocs/turnstile-logs.php
```

`ABSPATH` is used to locate the WordPress root directory.

### Standard WordPress/PHP log

```php
$turnstile_use_custom_log = false;
```

Logs are sent through `error_log()` and will normally appear in:

```text
/wp-content/debug.log
```

This requires WordPress debug logging to be enabled.

## Custom Log File Protection

When the custom log file is created automatically, it begins with:

```php
<?php
http_response_code(403);
exit;
```

This prevents the log contents from being displayed if someone attempts to open `turnstile-logs.php` through a web browser.

Each log entry is stored below that header as a PHP comment.

## File Permissions

The PHP process must have permission to create or update:

```text
/htdocs/turnstile-logs.php
```

Recommended file permissions:

```text
0644
```

This gives the file owner read/write access while allowing read-only access for the group and public.

The file must also be owned by, or writable by, the system user running PHP for the website.

Do not use `0777`.

If the file is not created or updated:

1. Confirm that the WordPress root directory is writable by the website’s PHP user.
2. Create `turnstile-logs.php` manually.
3. Add the protection header shown above.
4. Set the file permissions to `0644`.
5. Submit the form again and check for a new log entry.

## Log Format

Example:

```php
// [Turnstile Siteverify] {"time":"2026-07-22T18:28:06+00:00","form_id":"1","success":false,"error_codes":["invalid-input-response"]}
```

## Important

This code is intended for temporary diagnostics. Log files may contain IP addresses, user-agent strings, URLs, and form request information. Store and retain them appropriately, and remove the logger when troubleshooting is complete.

