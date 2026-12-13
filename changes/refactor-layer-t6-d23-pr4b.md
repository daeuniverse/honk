Changed

- Named DNS upstreams share positive bootstrap addresses within one pool. Network changes and a full DNS cache flush invalidate them. Bootstrap retries share the execution's 12-attempt limit.
- Bracketed DNS upstream hosts must be IPv6 literals. Bootstrap accepts only matching replies and addresses owned by the requested name or its CNAME target.
