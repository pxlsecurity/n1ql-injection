# Changelog

## 1.0.0

First release.

- `detect`: finds the injection context (string, number, with or without a trailing comment, inside brackets),
  confirms that the engine is N1QL, and saves the request for the following commands.
- `extract`: reads versions, the database user, buckets, collections, indexes, users, document keys and documents,
  or any N1QL expression. Fast reading with UNION when the page shows query results (one request per value);
  otherwise one character at a time through true/false answers.
- `ask`: evaluates one condition.
- Lab: Couchbase Community with a deliberately vulnerable shop API and a restricted database user.
