"""
RACE Project Automation
Central Configuration Loader
JIRA: RACEBI-1301

Responsibilities:
- Load all four YAML configuration files.
- Validate YAML syntax and root structure.
- Validate mandatory configuration sections.
- Resolve configuration paths independently of working directory.
- Reject missing, empty or malformed configurations.
- Cache successfully loaded configurations.
- Provide controlled access to configuration data.

Dependency:
    PyYAML
"""

from pathlib import Path
from copy import deepcopy
from threading import RLock
from typing import Any, Dict, Optional

import yaml


class ConfigurationError(Exception):
    """Raised when configuration loading or validation fails."""


class ConfigLoader:

    CONFIG_FILES = {
        "structural_rules": {
            "filename": "structural_rules.yaml",
            "root_section": "structural_validation",
            "required_sections": [
                "file_detection",
                "file_integrity",
                "header_validation",
                "column_detection",
                "schema_validation",
                "schema_evolution",
                "validation_behavior"
            ]
        },
        "schema_registry": {
            "filename": "schema_registry.yaml",
            "root_section": "schema_registry",
            "required_sections": [
                "registration",
                "schema_comparison",
                "schema_evolution",
                "approval",
                "datasets"
            ]
        },
        "privacy_rules": {
            "filename": "privacy_rules.yaml",
            "root_section": "privacy_validation",
            "required_sections": [
                "detection",
                "sensitive_categories",
                "classification",
                "enforcement",
                "masking",
                "audit",
                "failure_handling"
            ]
        },
        "classification_rules": {
            "filename": "classification_rules.yaml",
            "root_section": "classification_rules",
            "required_sections": [
                "levels",
                "category_mapping",
                "classification_precedence",
                "unknown_data",
                "enforcement",
                "audit"
            ]
        }
    }

    def __init__(self, config_dir: Optional[str] = None):

        if config_dir is None:
            # validation_engine -> pgm -> bi_server_source -> repository
            repository_root = Path(__file__).resolve().parents[3]

            config_dir = repository_root / "bi_server_config"

        self.config_dir = Path(config_dir).expanduser().resolve()

        self._cache: Dict[str, Dict[str, Any]] = {}
        self._lock = RLock()

    # --------------------------------------------------
    # CONFIGURATION NAME VALIDATION
    # --------------------------------------------------

    def _get_config_definition(self, config_name):

        if not isinstance(config_name, str):
            raise ConfigurationError(
                "Configuration name must be a string."
            )

        name = config_name.strip().lower()

        if name not in self.CONFIG_FILES:
            raise ConfigurationError(
                f"Unknown configuration: {config_name}. "
                f"Supported configurations: "
                f"{', '.join(self.CONFIG_FILES)}"
            )

        return name, self.CONFIG_FILES[name]

    # --------------------------------------------------
    # CONFIGURATION FILE PATH
    # --------------------------------------------------

    def _resolve_config_path(self, filename):

        path = (self.config_dir / filename).resolve()

        # Prevent paths from escaping the configured directory.
        if not path.is_relative_to(self.config_dir):
            raise ConfigurationError(
                "Configuration path escapes the configuration directory."
            )

        return path

    # --------------------------------------------------
    # YAML LOADING
    # --------------------------------------------------

    def _read_yaml(self, path):

        if not path.exists():
            raise ConfigurationError(
                f"Configuration file not found: {path}"
            )

        if not path.is_file():
            raise ConfigurationError(
                f"Configuration path is not a file: {path}"
            )

        if path.stat().st_size == 0:
            raise ConfigurationError(
                f"Configuration file is empty: {path.name}"
            )

        try:
            with path.open(
                "r",
                encoding="utf-8-sig"
            ) as file:

                data = yaml.safe_load(file)

        except yaml.YAMLError as exc:
            raise ConfigurationError(
                f"Invalid YAML syntax in {path.name}: {exc}"
            ) from exc

        except UnicodeDecodeError as exc:
            raise ConfigurationError(
                f"Invalid text encoding in {path.name}."
            ) from exc

        except OSError as exc:
            raise ConfigurationError(
                f"Unable to read {path.name}: {exc}"
            ) from exc

        if not isinstance(data, dict):
            raise ConfigurationError(
                f"{path.name} must contain a YAML mapping at its root."
            )

        return data

    # --------------------------------------------------
    # CONFIGURATION STRUCTURE VALIDATION
    # --------------------------------------------------

    @staticmethod
    def _validate_version(config, filename):

        if "version" not in config:
            raise ConfigurationError(
                f"Missing mandatory 'version' in {filename}."
            )

        version = config["version"]

        if isinstance(version, bool) or not isinstance(
            version, (str, int, float)
        ):
            raise ConfigurationError(
                f"Invalid version value in {filename}."
            )

        if not str(version).strip():
            raise ConfigurationError(
                f"Empty version value in {filename}."
            )

    @staticmethod
    def _validate_required_sections(
        config,
        root_section,
        required_sections,
        filename
    ):

        if root_section not in config:
            raise ConfigurationError(
                f"Missing root section '{root_section}' "
                f"in {filename}."
            )

        section = config[root_section]

        if not isinstance(section, dict):
            raise ConfigurationError(
                f"Section '{root_section}' in {filename} "
                f"must be a mapping."
            )

        for key in required_sections:

            if key not in section:
                raise ConfigurationError(
                    f"Missing mandatory section "
                    f"'{root_section}.{key}' in {filename}."
                )

            if not isinstance(section[key], dict):
                raise ConfigurationError(
                    f"Section '{root_section}.{key}' "
                    f"in {filename} must be a mapping."
                )

    def _validate_config(self, config, definition, filename):

        self._validate_version(config, filename)

        self._validate_required_sections(
            config,
            definition["root_section"],
            definition["required_sections"],
            filename
        )

        return True

    # --------------------------------------------------
    # LOAD SINGLE CONFIGURATION
    # --------------------------------------------------

    def load_config(
        self,
        config_name,
        reload=False
    ):

        name, definition = self._get_config_definition(
            config_name
        )

        with self._lock:

            if name in self._cache and not reload:
                return deepcopy(self._cache[name])

            path = self._resolve_config_path(
                definition["filename"]
            )

            config = self._read_yaml(path)

            self._validate_config(
                config,
                definition,
                definition["filename"]
            )

            self._cache[name] = deepcopy(config)

            return deepcopy(config)

    # --------------------------------------------------
    # LOAD ALL CONFIGURATIONS
    # --------------------------------------------------

    def load_all_configs(self, reload=False):

        # Read and validate all files into a temporary mapping. Do not publish
        # a partially refreshed cache if one configuration fails.
        loaded = {}
        with self._lock:
            for name, definition in self.CONFIG_FILES.items():
                if name in self._cache and not reload:
                    loaded[name] = deepcopy(self._cache[name])
                    continue
                path = self._resolve_config_path(definition["filename"])
                config = self._read_yaml(path)
                self._validate_config(config, definition, definition["filename"])
                loaded[name] = config

            self._cache.update({key: deepcopy(value) for key, value in loaded.items()})

        return deepcopy(loaded)

    # --------------------------------------------------
    # ACCESS CONFIGURATION SECTION
    # --------------------------------------------------

    def get_section(
        self,
        config_name,
        section_name
    ):

        if not isinstance(section_name, str) or not section_name.strip():
            raise ConfigurationError(
                "Section name must be a non-empty string."
            )

        config = self.load_config(config_name)

        if section_name not in config:
            raise ConfigurationError(
                f"Section '{section_name}' "
                f"not found in {config_name}."
            )

        return deepcopy(config[section_name])

    # --------------------------------------------------
    # CACHE MANAGEMENT
    # --------------------------------------------------

    def clear_cache(self):

        with self._lock:
            self._cache.clear()

    def get_loaded_configurations(self):

        with self._lock:
            return sorted(self._cache.keys())


# --------------------------------------------------
# COMMAND-LINE VALIDATION
# --------------------------------------------------

if __name__ == "__main__":

    try:

        loader = ConfigLoader()

        configurations = loader.load_all_configs()

        print("CONFIGURATION VALIDATION: PASSED")

        for name, config in configurations.items():

            print(
                f"{name}: "
                f"version={config.get('version')}"
            )

        print(
            f"Total configurations loaded: "
            f"{len(configurations)}"
        )

    except ConfigurationError as exc:

        print(f"CONFIGURATION VALIDATION: FAILED")
        print(str(exc))

        raise SystemExit(1)
