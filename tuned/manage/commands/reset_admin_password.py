import re
import click
from flask.cli import with_appcontext
from tuned.utils.dependencies import get_services
from tuned.dtos.base import BaseRequestDTO

# Minimum password policy for admin accounts
_MIN_LENGTH = 12
_SPECIAL_CHARS_DISPLAY = "!@#$%^&*()-_=+[]{}|;:,.<>?"
_PASSWORD_POLICY_RE = re.compile(
    r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()\-_=+\[\]{}|;:,.<>?]).{12,}$"
)

_POLICY_MESSAGE = (
    f"Password must be at least {_MIN_LENGTH} characters and contain: "
    "an uppercase letter, a lowercase letter, a digit, and a special character "
    f"({_SPECIAL_CHARS_DISPLAY})."
)


def _validate_password_strength(password: str) -> bool:
    return bool(_PASSWORD_POLICY_RE.match(password))


@click.command("resetadminpassword")
@with_appcontext
def reset_admin_password() -> None:
    try:
        user_service = get_services().user

        try:
            admin = user_service.get_admin_user()
        except Exception as e:
            click.echo(f"Error: Could not locate the admin user -- {e}", err=True)
            raise SystemExit(1)

        if not admin:
            click.echo("Error: No admin user found in the system.", err=True)
            raise SystemExit(1)

        click.echo("-" * 50)
        click.echo("Admin account located:")
        click.echo(f"  Username : {admin.username}")
        click.echo(f"  Email    : {admin.email}")
        click.echo(f"  User ID  : {admin.id}")
        click.echo("-" * 50)

        new_password = click.prompt(
            "New password",
            hide_input=True,
            confirmation_prompt="Confirm new password",
        )

        if not _validate_password_strength(new_password):
            click.echo(f"\nError: {_POLICY_MESSAGE}", err=True)
            raise SystemExit(1)

        locale = BaseRequestDTO(ip_address="cli", user_agent="cli-tool")
        user_service.reset_admin_password(
            user_id=str(admin.id),
            new_password=new_password,
            locale=locale,
        )

        click.echo(f"\nAdmin password reset successfully for: {admin.email}")

    except SystemExit:
        raise
    except Exception as e:
        click.echo(f"Error: Admin password reset failed -- {e}", err=True)
        raise SystemExit(1)

