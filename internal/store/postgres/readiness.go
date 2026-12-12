package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
)

// CheckRuntime checks storage/schema/privileges separately from HTTP liveness.
func CheckRuntime(ctx context.Context, pool *pgxpool.Pool) error {
	var safe bool
	err := pool.QueryRow(ctx, `SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
AND NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
AND NOT has_schema_privilege(current_schema(),'CREATE')
AND NOT has_database_privilege(current_database(),'TEMP')
AND has_table_privilege('users','SELECT') AND NOT has_table_privilege('users','UPDATE')
AND has_table_privilege('tickets','SELECT') AND has_table_privilege('tickets','INSERT') AND has_table_privilege('tickets','UPDATE')
AND has_table_privilege('sessions','SELECT') AND has_table_privilege('sessions','INSERT') AND has_table_privilege('sessions','UPDATE')
AND has_table_privilege('public_messages','SELECT') AND has_table_privilege('public_messages','INSERT')
AND has_table_privilege('internal_notes','SELECT') AND has_table_privilege('internal_notes','INSERT')
FROM pg_roles WHERE rolname=current_user`).Scan(&safe)
	if err != nil || !safe {
		return errors.New("runtime storage/schema/privilege check failed")
	}
	return nil
}
