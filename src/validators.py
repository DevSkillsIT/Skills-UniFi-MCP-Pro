import logging
from typing import Any, Dict, Optional, Tuple

from jsonschema import ValidationError, validate

logger = logging.getLogger("unifi-network-mcp")


def describe_error(e: ValidationError) -> str:
    """Say what is wrong without quoting the submitted value.

    jsonschema's own message embeds the value, which may be a passphrase or an
    SNMP community on its way to a transcript and to the log.
    """
    field = ".".join(str(p) for p in e.absolute_path)
    if e.validator in ("required", "additionalProperties", "dependentRequired"):
        message = e.message  # names fields only
    elif e.validator in ("anyOf", "oneOf", "allOf", "not", "if"):
        message = "does not match any accepted form"
    elif e.validator == "type":
        message = f"must be of type {e.validator_value}"
    elif e.validator == "enum":
        message = f"must be one of {e.validator_value}"
    else:
        message = f"must satisfy {e.validator}={e.validator_value}"
    return f"'{field}' {message}" if field else message


class ResourceValidator:
    """Base validator for UniFi Network resource creation."""

    def __init__(self, schema: Dict[str, Any], resource_name: str):
        self.schema = schema
        self.resource_name = resource_name

    def validate(self, params: Dict[str, Any]) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        """Validate parameters against schema.

        Args:
            params: The parameters to validate

        Returns:
            Tuple of (is_valid, error_message, validated_params)
        """
        try:
            # Validate against JSON schema
            validate(instance=params, schema=self.schema)

            # Additional custom validation could be added here

            return True, None, params
        except ValidationError as e:
            message = f"{self.resource_name} validation error: {describe_error(e)}"
            logger.error(message)
            return False, message, None
        except Exception as e:
            logger.error(
                f"Unexpected error validating {self.resource_name}: {str(e)}",
                exc_info=True,
            )
            return (
                False,
                f"Unexpected error validating {self.resource_name}: {str(e)}",
                None,
            )


def create_response(success: bool, data: Any = None, error: str = None) -> Dict[str, Any]:
    """Create a standardized response format for all creation operations.

    Args:
        success: Whether the operation was successful
        data: The data to include in the response (typically a resource ID or object)
        error: Error message if the operation failed

    Returns:
        A standardized response dictionary
    """
    response = {"success": success}

    if success and data is not None:
        if isinstance(data, str):
            response["id"] = data
        else:
            response["data"] = data

    if not success and error:
        response["error"] = error

    return response
