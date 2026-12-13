Changed

- Hysteria2 reuses Salamander password state and writes UDP destinations without a 2 KiB address buffer.
- TUIC and Juicity now accept the same path MTU discovery switch as Hysteria2, including in subscriptions and exported share links.
- Clash and sing-box imports support ECH. Invalid explicit ECH lists reject the affected node; malformed discovery replies are cached as misses for five minutes.
