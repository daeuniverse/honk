Fixed

- After a TCP half-close, a stalled splice relay now expires on its first poll after 30 idle seconds, even if the task was not scheduled regularly. Bytes transferred before the half-close no longer extend that deadline.
