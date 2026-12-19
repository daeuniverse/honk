Internal

- Read the adaptive clock events with the owner snapshot in the driven-kernel clock tests, so a stale snapshot cannot satisfy the wait.
- Wait for transmit publication before checking adaptive qualification.
- Log "XDP admission closed; UMEM retained until process exit" again when the XDP datapath finishes shutting down, as the daemon smoke gate expects.
- Build the optimized real-kernel test binaries in their own CI step and reuse them in the gate steps, which now get 120 minutes.
- Run every real-kernel gate even after one fails, run each TUN case as its own gate, and list each gate's result and time in the job summary.
- List the ignored tests that no real-kernel gate runs, as a report that does not fail the job.
- Write the XDP, TUN and Host smoke artifacts on guest tmpfs and copy them to the workspace without ownership when the gate ends, as the shared workspace refuses chown and reads of files still being appended. A failed copy warns and keeps the smoke result.
- Stop the TUN daemon before quiescing the source link in the TUN smoke, skip fdinfo entries that close during the identity scan, and run five more kernel tests in the XDP daemon smoke.
- Wait until the kernel has finished sending MLD reports on the TUN before the TUN smoke starts counting its packets.
