Changed

- The native API can create, edit and delete groups and providers, and create and delete nodes, in a configuration file that holds a listener secret, such as a single `config.dae`. Replacing such a file as a whole stays refused, and an edit that would change a secret declaration or copy a secret value is refused before anything is written.
