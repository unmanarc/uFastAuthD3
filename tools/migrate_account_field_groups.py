"""Migrate account fields to mandatory, ordered groups with protected foreign keys."""

import argparse
import json
from pathlib import Path
import sqlite3


def quote_identifier(name):
    """@brief Quote a schema-owned SQLite identifier."""
    return '"' + name.replace('"', '""') + '"'


def require_group_assignments(connection):
    """@brief Rebuild the field table with NOT NULL and RESTRICT while preserving its indexes and triggers."""
    columns = connection.execute('PRAGMA table_info(accountDetailFields)').fetchall()
    group_column = next(row for row in columns if row[1] == 'f_groupName')
    group_key = next(row for row in connection.execute('PRAGMA foreign_key_list(accountDetailFields)') if row[3] == 'f_groupName')
    if group_column[3] and group_key[6] == 'RESTRICT':
        return
    if connection.execute("SELECT COUNT(*) FROM accountDetailFields WHERE f_groupName IS NULL OR trim(f_groupName)=''").fetchone()[0]:
        connection.execute("INSERT OR IGNORE INTO accountDetailFieldGroups(groupName,orderPriority) "
                           "SELECT 'Additional Information',COALESCE(MAX(orderPriority),-1)+1 FROM accountDetailFieldGroups")
        connection.execute("UPDATE accountDetailFields SET f_groupName='Additional Information' WHERE f_groupName IS NULL OR trim(f_groupName)=''")
    saved_schema = connection.execute("SELECT sql FROM sqlite_master WHERE tbl_name='accountDetailFields' "
                                      "AND type IN ('index','trigger') AND sql IS NOT NULL").fetchall()
    definitions = []
    for _, name, kind, not_null, default, _ in columns:
        if name == 'f_groupName':
            definitions.append('f_groupName VARCHAR(256) NOT NULL CHECK(length(trim(f_groupName)) > 0) '
                               'REFERENCES accountDetailFieldGroups(groupName) ON UPDATE CASCADE ON DELETE RESTRICT')
        else:
            definition = quote_identifier(name) + ' ' + kind
            if not_null:
                definition += ' NOT NULL'
            if default is not None:
                definition += ' DEFAULT ' + default
            definitions.append(definition)
    primary = [row[1] for row in sorted(columns, key=lambda row: row[5]) if row[5]]
    if primary:
        definitions.append('PRIMARY KEY (' + ','.join(quote_identifier(name) for name in primary) + ')')
    names = ','.join(quote_identifier(row[1]) for row in columns)
    connection.execute('CREATE TABLE accountDetailFields_required (' + ','.join(definitions) + ')')
    connection.execute('INSERT INTO accountDetailFields_required (' + names + ') SELECT ' + names + ' FROM accountDetailFields')
    connection.execute('DROP TABLE accountDetailFields')
    connection.execute('ALTER TABLE accountDetailFields_required RENAME TO accountDetailFields')
    for (statement,) in saved_schema:
        connection.execute(statement)


def migrate(database):
    """@brief Preserve field values and metadata while adding group order and a real foreign key."""
    connection = sqlite3.connect('file:' + str(Path(database).resolve()) + '?mode=rw', uri=True)
    try:
        # Rebuild only the parent definition table; preserve dependent tables and validate before commit.
        connection.execute('PRAGMA foreign_keys=OFF')
        with connection:
            connection.execute('BEGIN IMMEDIATE')
            values = connection.execute('SELECT * FROM accountDetailValues ORDER BY f_accountUUID, f_fieldName').fetchall()
            connection.execute('CREATE TABLE IF NOT EXISTS accountDetailFieldGroups ('
                               'groupName VARCHAR(256) NOT NULL PRIMARY KEY, orderPriority INTEGER NOT NULL)')
            columns = {row[1] for row in connection.execute('PRAGMA table_info(accountDetailFieldGroups)')}
            if 'orderPriority' not in columns:
                connection.execute('ALTER TABLE accountDetailFieldGroups ADD COLUMN orderPriority INTEGER NOT NULL DEFAULT 0')
                names = connection.execute('SELECT groupName FROM accountDetailFieldGroups ORDER BY groupName').fetchall()
                connection.executemany('UPDATE accountDetailFieldGroups SET orderPriority=? WHERE groupName=?',
                                       [(index, name) for index, (name,) in enumerate(names)])
            columns = {row[1] for row in connection.execute('PRAGMA table_info(accountDetailFields)')}
            if 'f_groupName' not in columns:
                connection.execute('ALTER TABLE accountDetailFields ADD COLUMN f_groupName VARCHAR(256) DEFAULT NULL '
                                   'REFERENCES accountDetailFieldGroups(groupName) ON UPDATE CASCADE ON DELETE RESTRICT')

            # Remove the former presentation attribute only after its assignment has been persisted.
            fields = connection.execute('SELECT fieldName, jsonExtendedAttribs, f_groupName FROM accountDetailFields').fetchall()
            for name, encoded, assigned_group in fields:
                attributes = json.loads(encoded) if encoded else None
                if not isinstance(attributes, dict) or 'groupName' not in attributes:
                    continue
                legacy_group = attributes.pop('groupName')
                if isinstance(legacy_group, str) and legacy_group and not assigned_group:
                    connection.execute('INSERT OR IGNORE INTO accountDetailFieldGroups(groupName, orderPriority) '
                                       'SELECT ?, COALESCE(MAX(orderPriority), -1) + 1 FROM accountDetailFieldGroups', (legacy_group,))
                    connection.execute('UPDATE accountDetailFields SET f_groupName=? WHERE fieldName=?', (legacy_group, name))
                connection.execute('UPDATE accountDetailFields SET jsonExtendedAttribs=? WHERE fieldName=?',
                                   (json.dumps(attributes, ensure_ascii=False), name))
            require_group_assignments(connection)
            connection.execute('CREATE INDEX IF NOT EXISTS idx_accountDetailFields_groupName ON accountDetailFields(f_groupName)')
            if connection.execute('PRAGMA foreign_key_check(accountDetailFields)').fetchall():
                raise RuntimeError('Account field group foreign key validation failed')
            if values != connection.execute('SELECT * FROM accountDetailValues ORDER BY f_accountUUID, f_fieldName').fetchall():
                raise RuntimeError('Account detail values changed during migration')
    finally:
        connection.close()


def main():
    """@brief Migrate only the explicitly selected, existing database."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database', required=True, type=Path)
    args = parser.parse_args()
    migrate(args.database)
    print('Migrated mandatory ordered account field groups: ' + str(args.database))


if __name__ == '__main__':
    main()
