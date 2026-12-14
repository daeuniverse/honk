Fixed

- Score limits inconclusive TCP recovery attempts and ignores superseded leases.
- Score can recover a stalled hot pool from a working cold node and prefer working QUIC paths without disabling ordinary UDP.
- Temporary target detours in nested Score groups preserve their parent slots. Network changes in the main control loop rearm recovery.
