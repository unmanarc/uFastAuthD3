"""Verify that the one-time group migration preserves account data and enforces relationships."""

import importlib.util
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('group_migration', Path(__file__).resolve().parents[1] / 'tools/migrate_account_field_groups.py')
MIGRATION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MIGRATION)


class GroupMigrationTests(unittest.TestCase):
    """Exercise the previous JSON schema and verify the resulting relational behavior."""

    def setUp(self):
        """@brief Seed the previous schema and two names with a shared JSON group assignment."""
        self.directory = tempfile.TemporaryDirectory()
        self.database = Path(self.directory.name) / 'main.db'
        with sqlite3.connect(self.database) as connection:
            connection.executescript('''
                CREATE TABLE accountDetailFieldGroups(groupName TEXT PRIMARY KEY);
                CREATE TABLE accountDetailFields(fieldName TEXT PRIMARY KEY, fieldDescription TEXT,
                    jsonExtendedAttribs TEXT, orderPriority INTEGER);
                CREATE TABLE accountDetailValues(f_accountUUID TEXT, f_fieldName TEXT, value TEXT, lastUpdate TEXT);
                INSERT INTO accountDetailFieldGroups VALUES('Personal Information'), ('Empty group');
                INSERT INTO accountDetailValues VALUES('user', 'FIRSTNAME', 'Alex', '2026-11-30'),
                    ('user', 'LASTNAME', 'Morgan', '2026-11-30');
            ''')
            attributes = json.dumps({'groupName': 'Personal Information', 'security': {'canUserEdit': True}})
            connection.executemany('INSERT INTO accountDetailFields VALUES(?, ?, ?, ?)',
                                   [('FIRSTNAME', 'First name', attributes, 2), ('LASTNAME', 'Last name', attributes, 5)])

    def tearDown(self):
        """@brief Remove the isolated migration database."""
        self.directory.cleanup()

    def test_relations_order_and_idempotence(self):
        """@brief Migrate names into a real shared group, then verify SQL cascades and repeated execution."""
        MIGRATION.migrate(self.database)
        with sqlite3.connect(self.database) as connection:
            connection.execute('PRAGMA foreign_keys=ON')
            rows = connection.execute('SELECT fieldName, f_groupName, orderPriority, jsonExtendedAttribs FROM accountDetailFields ORDER BY fieldName').fetchall()
            self.assertEqual([(row[0], row[1], row[2]) for row in rows],
                             [('FIRSTNAME', 'Personal Information', 2), ('LASTNAME', 'Personal Information', 5)])
            self.assertTrue(all(json.loads(row[3]) == {'security': {'canUserEdit': True}} for row in rows))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE accountDetailFields SET f_groupName='Missing group'")
            connection.execute("UPDATE accountDetailFieldGroups SET orderPriority=42 WHERE groupName='Personal Information'")
            connection.execute("UPDATE accountDetailFieldGroups SET groupName='Profile' WHERE groupName='Personal Information'")
            self.assertEqual(connection.execute('SELECT DISTINCT f_groupName FROM accountDetailFields').fetchall(), [('Profile',)])
        MIGRATION.migrate(self.database)
        with sqlite3.connect(self.database) as connection:
            connection.execute('PRAGMA foreign_keys=ON')
            self.assertEqual(connection.execute("SELECT orderPriority FROM accountDetailFieldGroups WHERE groupName='Profile'").fetchone(), (42,))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM accountDetailFieldGroups WHERE groupName='Profile'")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute('UPDATE accountDetailFields SET f_groupName=NULL')
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE accountDetailFields SET f_groupName=''")
            connection.execute("DELETE FROM accountDetailFieldGroups WHERE groupName='Empty group'")
            self.assertEqual(connection.execute('SELECT value FROM accountDetailValues ORDER BY f_fieldName').fetchall(), [('Alex',), ('Morgan',)])
            self.assertEqual(connection.execute('PRAGMA foreign_key_check').fetchall(), [])

    def test_failed_migration_rolls_back(self):
        """@brief Invalid legacy JSON must roll back the schema and earlier assignment updates."""
        with sqlite3.connect(self.database) as connection:
            connection.execute("UPDATE accountDetailFields SET jsonExtendedAttribs='invalid JSON' WHERE fieldName='LASTNAME'")
        with self.assertRaises(json.JSONDecodeError):
            MIGRATION.migrate(self.database)
        with sqlite3.connect(self.database) as connection:
            self.assertNotIn('f_groupName', {row[1] for row in connection.execute('PRAGMA table_info(accountDetailFields)')})
            self.assertNotIn('orderPriority', {row[1] for row in connection.execute('PRAGMA table_info(accountDetailFieldGroups)')})

    def test_unassigned_fields_get_a_real_group(self):
        """@brief Assign legacy nulls to Additional Information and preserve custom indexes during rebuilding."""
        with sqlite3.connect(self.database) as connection:
            connection.execute("INSERT INTO accountDetailFields VALUES('OTHER','Other information',NULL,9)")
            connection.execute('CREATE INDEX customFieldOrder ON accountDetailFields(orderPriority)')
        MIGRATION.migrate(self.database)
        with sqlite3.connect(self.database) as connection:
            self.assertEqual(connection.execute("SELECT f_groupName,orderPriority FROM accountDetailFields WHERE fieldName='OTHER'").fetchone(),
                             ('Additional Information', 9))
            self.assertTrue(next(row for row in connection.execute('PRAGMA table_info(accountDetailFields)') if row[1] == 'f_groupName')[3])
            self.assertIn('customFieldOrder', {row[1] for row in connection.execute('PRAGMA index_list(accountDetailFields)')})


if __name__ == '__main__':
    unittest.main()
