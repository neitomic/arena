# Backlog

- Record the last time each image in the Docker registry cache was pulled, and delete images that have not been used so the disk can be reclaimed. Distribution does not store last use. `scheduler-state.json` only records when a cached manifest or blob should be checked against Docker Hub again, set at the first pull plus 168 hours. A later pull does not move that time, and the expiry does not delete the image. `registry garbage-collect` removes blobs that no manifest references. The layer file's access time is not a reliable clock.
