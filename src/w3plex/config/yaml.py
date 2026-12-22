import io
import os

from ruamel import yaml
from ruamel.yaml import comments

from ..exceptions import ConfigError


# Check if a string starts with '0x' and has valid hexadecimal digits afterwards
def is_hex(value):
    if not value.startswith("0x"):
        return False
    try:
        int(value, 16)
        return True
    except ValueError:
        return False


class Include:
    def __init__(
        self,
        filename,
        comments: dict[str, str] | None = None,
        items: list[str] | None = None,
    ):
        self.filename = filename
        self.comments = comments
        self.items = items


class Loader(yaml.RoundTripLoader):
    """Custom loader that supports !include directive."""

    strict_items = False

    def __init__(self, stream, *args, **kwargs):
        self._root = os.path.split(stream.name)[0]
        super().__init__(stream, *args, **kwargs)

    def flatten_mapping(self, node):
        index = 0
        while index < len(node.value):
            key_node, value_node = node.value[index]
            if (
                key_node.tag == "tag:yaml.org,2002:merge"
                and value_node.tag == "!include"
            ):
                # in case of merging !include tags, we need to create a dummy node
                # and replace the value_node with it
                # to avoid ruamel.yaml from raising an error
                # since flatten_mapping expects a value node to be a MappingNode
                # but !include is a ScalarNode
                dummy_node = yaml.MappingNode(tag="!include", value=value_node.value)
                self.constructed_objects[dummy_node] = self.construct_object(
                    value_node, deep=True
                )
                node.value[index] = (key_node, dummy_node)
            index += 1
        return super().flatten_mapping(node)

    def _load_yaml(self, filename):
        with open(filename, "r") as f:
            expanded = os.path.expandvars(f.read())
            stream = io.StringIO(expanded)
            stream.name = os.path.abspath(filename)
            return yaml.load(stream, Loader=Loader)

    def construct_mapping(self, node, maptyp, deep=False):
        super().construct_mapping(node, maptyp, deep=deep)
        # A merge can move a reader out of its included document.
        if "file" in maptyp:
            if any(key.value == "file" for key, _ in node.value):
                maptyp.__file_source__ = node.start_mark.name
            else:
                for _, merged in maptyp.merge:
                    if "file" in merged:
                        maptyp.__file_source__ = merged.__file_source__
                        break

    def include(self, node):
        parts = None
        if isinstance(node, yaml.ScalarNode):
            name = self.construct_scalar(node)
        elif isinstance(node, yaml.MappingNode):
            mapping = comments.CommentedMap()
            self.construct_mapping(node, maptyp=mapping, deep=True)
            name = mapping["file"]
            parts = mapping.get("items")
        else:
            raise TypeError("Unrecognized node type in !include directive")

        filename = os.path.join(self._root, name)
        content = self._load_yaml(filename)
        if parts is not None:
            selected = comments.CommentedMap()
            for part in parts:
                if part in content:
                    selected[part] = content[part]
                elif self.strict_items:
                    raise ConfigError(f"{filename}: missing include item {part!r}")
            if "file" in selected:
                selected.__file_source__ = content.__file_source__
            content = selected
        content.__include_path__ = os.path.abspath(filename)
        return content

    # Custom constructor for values that start with "0x"
    def hex_string_constructor(self, node):
        if isinstance(node, yaml.ScalarNode):
            value = self.construct_scalar(node)
            if is_hex(value):
                return str(value)
        return self.construct_yaml_int(node)


Loader.add_constructor("tag:yaml.org,2002:int", Loader.hex_string_constructor)
Loader.add_constructor("!include", Loader.include)


class Dumper(yaml.RoundTripDumper):
    def increase_indent(self, flow=False, sequence=False, *args, **kwargs):
        return super().increase_indent(flow, False, *args, **kwargs)

    # Custom representer for "0x" strings
    def represent_hex_string(self, data):
        return self.represent_scalar("tag:yaml.org,2002:str", data)

    def represent_include(self, data: Include):
        value = (
            comments.CommentedMap()
        )  # Using CommentedMap to keep the style and comments
        value["file"] = data.filename
        if data.items is not None:
            value["items"] = data.items
        for key, comment in (data.comments or {}).items():
            # This places a comment on the 'items' line, without an actual value for 'items'
            value.yaml_set_comment_before_after_key(key, before=comment)

        # Create a mapping node with the '!include' tag. This node contains the other nodes as values.
        node = self.represent_mapping("!include", value, flow_style=False)

        return node


Dumper.add_representer(str, Dumper.represent_hex_string)
Dumper.add_representer(Include, Dumper.represent_include)
