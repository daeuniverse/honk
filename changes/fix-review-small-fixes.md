Fixed

- The first Clash `/traffic` frame after a period without clients no longer reports all traffic since the last client as one second.
- The standalone DNS TCP listener waits 100 ms before it accepts again when file descriptors run out, instead of using a full CPU core.
- A gRPC connection uses a 16 MiB receive window instead of 2 GiB, so a client that reads slowly no longer makes honk buffer most of the download.
