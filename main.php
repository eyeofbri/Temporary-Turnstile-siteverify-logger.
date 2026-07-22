<?php

/**
 * Temporary Turnstile siteverify logger.
 *
 * Logs Cloudflare Turnstile verification responses made through the
 * WordPress HTTP API.
 *
 * Remove after troubleshooting.
 *
 * IMPORTANT:
 * This does NOT log the raw Turnstile token or secret key.
 * It only logs token length and a shortened SHA-256 hash for comparison.
 */

/**
 * Logging destination:
 *
 * true  = /htdocs/turnstile-logs.php
 * false = standard PHP error log / WordPress debug.log
 */
$turnstile_use_custom_log = true;

add_action('http_api_debug', function ($response, $context, $class, $parsed_args, $url) use ($turnstile_use_custom_log) {

    if (strpos($url, 'challenges.cloudflare.com/turnstile/v0/siteverify') === false) {
        return;
    }

    /**
     * ABSPATH normally points to the WordPress/htdocs root.
     */
    $log_file   = trailingslashit(ABSPATH) . 'turnstile-logs.php';
    $log_prefix = '[Turnstile Siteverify] ';

    /**
     * Write the log entry to the selected destination.
     */
    $write_log = static function (array $log_data) use (
        $turnstile_use_custom_log,
        $log_file,
        $log_prefix
    ) {
        $encoded_log = wp_json_encode(
            $log_data,
            JSON_UNESCAPED_SLASHES
        );

        /**
         * Write to the normal PHP error log.
         *
         * When WP_DEBUG_LOG is enabled, this normally writes to:
         * /wp-content/debug.log
         */
        if (!$turnstile_use_custom_log) {
            return error_log($log_prefix . $encoded_log);
        }

        /**
         * Create the protected custom log file if it does not exist.
         */
        if (!file_exists($log_file)) {
            $file_header = "<?php\n"
                . "http_response_code(403);\n"
                . "exit;\n\n";

            $created = @file_put_contents(
                $log_file,
                $file_header,
                LOCK_EX
            );

            if ($created === false) {
                return false;
            }
        }

        /**
         * Store each log entry as a PHP comment.
         */
        $log_line = '// '
            . $log_prefix
            . $encoded_log
            . PHP_EOL;

        return false !== @file_put_contents(
            $log_file,
            $log_line,
            FILE_APPEND | LOCK_EX
        );
    };

    /**
     * Try to detect the Gravity Forms form ID.
     */
    $form_id = 'unknown';

    if (isset($_POST['gform_submit'])) {
        $form_id = sanitize_text_field(
            wp_unslash($_POST['gform_submit'])
        );
    } else {
        foreach ($_POST as $key => $value) {
            if (
                preg_match(
                    '/^gform_source_page_number_(\d+)$/',
                    (string) $key,
                    $matches
                )
            ) {
                $form_id = $matches[1];
                break;
            }

            if (
                preg_match(
                    '/^gform_target_page_number_(\d+)$/',
                    (string) $key,
                    $matches
                )
            ) {
                $form_id = $matches[1];
                break;
            }

            if (
                preg_match(
                    '/^is_submit_(\d+)$/',
                    (string) $key,
                    $matches
                )
            ) {
                $form_id = $matches[1];
                break;
            }
        }
    }

    /**
     * Find the Turnstile token in the original form POST.
     */
    $possible_post_token_fields = [
        'cf-turnstile-response',
        'g-recaptcha-response',
    ];

    $post_token_field  = 'not_found';
    $post_token_exists = false;
    $post_token_empty  = true;
    $post_token_length = 0;
    $post_token_hash   = 'none';

    foreach ($possible_post_token_fields as $field_name) {
        if (isset($_POST[$field_name])) {
            $post_token_field  = $field_name;
            $post_token_exists = true;

            $post_token = sanitize_textarea_field(
                wp_unslash($_POST[$field_name])
            );

            $post_token_length = strlen($post_token);
            $post_token_empty  = ($post_token_length === 0);

            if (!$post_token_empty) {
                $post_token_hash = substr(
                    hash('sha256', $post_token),
                    0,
                    16
                );
            }

            break;
        }
    }

    /**
     * Find the token sent to Cloudflare's siteverify endpoint.
     */
    $request_body = $parsed_args['body'] ?? [];

    $siteverify_token_exists = false;
    $siteverify_token_empty  = true;
    $siteverify_token_length = 0;
    $siteverify_token_hash   = 'none';

    if (is_array($request_body)) {
        if (isset($request_body['response'])) {
            $siteverify_token_exists = true;

            $siteverify_token = (string) $request_body['response'];

            $siteverify_token_length = strlen($siteverify_token);
            $siteverify_token_empty  = ($siteverify_token_length === 0);

            if (!$siteverify_token_empty) {
                $siteverify_token_hash = substr(
                    hash('sha256', $siteverify_token),
                    0,
                    16
                );
            }
        }
    } elseif (is_string($request_body)) {
        parse_str($request_body, $body_parts);

        if (isset($body_parts['response'])) {
            $siteverify_token_exists = true;

            $siteverify_token = (string) $body_parts['response'];

            $siteverify_token_length = strlen($siteverify_token);
            $siteverify_token_empty  = ($siteverify_token_length === 0);

            if (!$siteverify_token_empty) {
                $siteverify_token_hash = substr(
                    hash('sha256', $siteverify_token),
                    0,
                    16
                );
            }
        }
    }

    /**
     * Base log data.
     */
    $log_data = [
        'time'                    => gmdate('c'),
        'form_id'                 => $form_id,
        'request_uri'             => isset($_SERVER['REQUEST_URI'])
            ? esc_url_raw(wp_unslash($_SERVER['REQUEST_URI']))
            : 'unknown',
        'referer'                 => isset($_SERVER['HTTP_REFERER'])
            ? esc_url_raw(wp_unslash($_SERVER['HTTP_REFERER']))
            : 'none',
        'siteverify_url'          => $url,
        'http_method'             => $parsed_args['method'] ?? 'unknown',
        'ip'                      => $_SERVER['REMOTE_ADDR'] ?? 'unknown',
        'user_agent'              => $_SERVER['HTTP_USER_AGENT'] ?? 'unknown',

        'post_token_field'        => $post_token_field,
        'post_token_exists'       => $post_token_exists,
        'post_token_empty'        => $post_token_empty,
        'post_token_length'       => $post_token_length,
        'post_token_hash'         => $post_token_hash,

        'siteverify_token_exists' => $siteverify_token_exists,
        'siteverify_token_empty'  => $siteverify_token_empty,
        'siteverify_token_length' => $siteverify_token_length,
        'siteverify_token_hash'   => $siteverify_token_hash,
    ];

    /**
     * Handle WordPress HTTP/API-level errors.
     */
    if (is_wp_error($response)) {
        $log_data['wp_error'] = $response->get_error_message();

        $write_log($log_data);
        return;
    }

    /**
     * Handle the Cloudflare response.
     */
    $status_code = wp_remote_retrieve_response_code($response);
    $body        = wp_remote_retrieve_body($response);
    $json        = json_decode($body, true);

    $log_data['http_status'] = $status_code;

    if (is_array($json)) {
        $log_data['success']      = $json['success'] ?? null;
        $log_data['error_codes']  = $json['error-codes'] ?? [];
        $log_data['hostname']     = $json['hostname'] ?? null;
        $log_data['action']       = $json['action'] ?? null;
        $log_data['cdata']        = $json['cdata'] ?? null;
        $log_data['challenge_ts'] = $json['challenge_ts'] ?? null;
    } else {
        $log_data['raw_body'] = substr($body, 0, 500);
    }

    $write_log($log_data);

}, 10, 5);
