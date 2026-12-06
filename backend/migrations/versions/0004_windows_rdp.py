"""Add Windows RDP inventory and preserve the protocol of historical sessions."""
from alembic import op
import sqlalchemy as sa

revision = "0004"
down_revision = "0003"


def upgrade():
    op.add_column("vms", sa.Column("protocol", sa.String(8), nullable=False, server_default="ssh"))
    op.add_column("vms", sa.Column("rdp_domain", sa.String(253), nullable=False, server_default=""))
    op.add_column("vms", sa.Column("rdp_cert_fingerprint", sa.String(95), nullable=False, server_default=""))
    op.add_column("terminal_tickets", sa.Column("protocol", sa.String(8), nullable=False, server_default="ssh"))
    op.create_check_constraint("ck_vm_protocol", "vms", "protocol IN ('ssh', 'rdp')")
    op.create_check_constraint("ck_ticket_protocol", "terminal_tickets", "protocol IN ('ssh', 'rdp')")


def downgrade():
    op.drop_constraint("ck_ticket_protocol", "terminal_tickets")
    op.drop_constraint("ck_vm_protocol", "vms")
    op.drop_column("terminal_tickets", "protocol")
    for column in ("rdp_cert_fingerprint", "rdp_domain", "protocol"):
        op.drop_column("vms", column)
