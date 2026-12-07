// Package sqlstore is the SQL storage adapter: it implements the domain
// repository interfaces of citius-core (key.Repository, and policy and provider
// to come) on the SQL storage layer (sqlstore/db), through GORM.
//
// The domain packages define the repository interfaces and stay storage-free;
// this package is the only one importing both a domain package and
// sqlstore/db. A binary that stores in SQL wires this package with a dialect
// (sqlstore/sqlite, or the PostgreSQL dialect of citius-server); a binary that
// does not, such as the Vault plugin, never imports it and links neither GORM
// nor a database driver.
//
// sqlstore shares the citius-core module for now, so the module requires GORM
// and the SQLite driver, but nothing outside sqlstore/... imports them (a
// depguard rule enforces it). Giving sqlstore its own go.mod is tracked as a
// future improvement.
//
// Every aggregate's repository lives here rather than in one package per
// aggregate: they share row conversions, the version-guard pattern and
// transactions spanning several aggregates (spec v3 §1).
package sqlstore
