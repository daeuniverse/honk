Changed

- Outbound flow traces record `target_request_sent` when the final hop writes and flushes its request to its stream. This does not confirm UDP submission or peer receipt; target confirmation still requires a positive protocol response.
