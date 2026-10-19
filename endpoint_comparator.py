
import json
from pathlib import Path

HTTP_METHODS = {
    "GET", "POST", "PUT", "PATCH",
    "DELETE", "OPTIONS", "HEAD", "TRACE"
}


def load_openapi_spec(spec_path):
    """Load and validate the basic structure of an OpenAPI JSON file."""
    with Path(spec_path).open("r", encoding="utf-8") as file:
        spec = json.load(file)

    if not isinstance(spec, dict) or not isinstance(
        spec.get("paths"), dict
    ):
        raise ValueError("Invalid OpenAPI specification: missing paths")

    return spec


def normalize_path(path):
    """Remove query parameters and normalize trailing slashes."""
    path = path.split("?", 1)[0]

    if not path.startswith("/"):
        path = "/" + path

    if path != "/":
        path = path.rstrip("/")

    return path


def path_matches(spec_path, actual_path):
    """Match literal paths and OpenAPI parameters such as {id}."""
    spec_parts = normalize_path(spec_path).strip("/").split("/")
    actual_parts = normalize_path(actual_path).strip("/").split("/")

    if spec_path == "/" and normalize_path(actual_path) == "/":
        return True

    if len(spec_parts) != len(actual_parts):
        return False

    for expected, actual in zip(spec_parts, actual_parts):
        is_parameter = (
            expected.startswith("{") and expected.endswith("}")
        )

        if is_parameter:
            if not actual:
                return False
        elif expected != actual:
            return False

    return True


def analyze_endpoint(method, endpoint, spec):
    """Return VERIFIED, SHADOW_API, or ZOMBIE_API."""
    method = method.upper().strip()
    endpoint = normalize_path(endpoint)

    if method not in HTTP_METHODS:
        raise ValueError(f"Unsupported HTTP method: {method}")

    # Team-defined legacy version convention.
    if endpoint.startswith(("/api/v0/", "/v0/")):
        return "ZOMBIE_API"

    matching_operations = []

    for spec_path, operations in spec["paths"].items():
        if not path_matches(spec_path, endpoint):
            continue

        if not isinstance(operations, dict):
            continue

        operation = operations.get(method.lower())

        if isinstance(operation, dict):
            matching_operations.append(operation)

    if any(op.get("deprecated") is True
           for op in matching_operations):
        return "ZOMBIE_API"

    if matching_operations:
        return "VERIFIED"

    return "SHADOW_API"
