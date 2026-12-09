Fixed

- Packet UDP on XDP, TUN and embedded devices admits up to 1,024 endpoints when memory permits. Live UDP work has a separate ceiling and leaves unused credit available to other traffic.
- Physical XDP bonds retain the original TCP owner across member changes, including unequal queue counts. Cross-worker bursts can now queue up to 256 packets per destination, with 512 cells shared across workers.
