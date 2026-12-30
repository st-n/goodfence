# Sees every file that Godot's own shader preprocessor asks for, also a missing one, and from which file it asks.
# The preprocessor pastes an included text into the including one. So each text goes in between two includes of files
# that do not exist: when the preprocessor asks for the first, the text begins, at the second it ends.
extends ResourceFormatLoader

const BEGIN := "res://.begin/"
const END := "res://.end/"
var names: Array[String] = []
var inside: Array[String] = []
var returned: Array[Resource] = []
var muted := false
# Godot skips a file that it has pasted before. Without the includes of the included files each direct one is asked for.
var direct_only := false
var edges := {}

func _get_recognized_extensions() -> PackedStringArray:
	return PackedStringArray(["gdshader", "gdshaderinc"])

func _handles_type(_type: StringName) -> bool:
	return true

func _get_resource_type(path: String) -> String:
	return {"gdshader": "Shader", "gdshaderinc": "ShaderInclude"}.get(path.get_extension(), "")

func _exists(path: String) -> bool:
	forget()
	if path.begins_with(BEGIN) or path.begins_with(END):
		return true
	var found := FileAccess.file_exists(path)
	if not found:
		note(path, false)
	return found

func _load(path: String, _original: String, _threads: bool, _cache: int) -> Variant:
	forget()
	var shader: Resource = Shader.new() if path.get_extension() == "gdshader" else ShaderInclude.new()
	returned.push_back(shader)
	if muted:
		return shader
	if path.begins_with(BEGIN):
		inside.push_back(names[path.get_file().to_int()])
	elif path.begins_with(END):
		inside.pop_back()
	elif inside.is_empty():
		returned.clear()
		inside.push_back(path)
		shader.take_over_path(path)
		shader.code = FileAccess.get_file_as_string(path)
		inside.clear()
		returned.push_back(shader)
	else:
		note(path, true)
		var text := FileAccess.get_file_as_string(path)
		if direct_only:
			text = "\n".join(Array(text.split("\n")).filter(func(line): return not line.strip_edges().begins_with("#include")))
		var number := names.size()
		names.push_back(path)
		muted = true
		shader.code = "#include \"%s%d.gdshaderinc\"\n%s\n#include \"%s%d.gdshaderinc\"\n" % [
			BEGIN, number, text, END, number]
		muted = false
	return shader

# A file that stays in the cache would not be asked for a second time.
func forget() -> void:
	for shader in returned:
		shader.resource_path = ""
	returned.clear()

func note(path: String, found: bool) -> void:
	if not muted and not inside.is_empty():
		var key := "%s\n%s" % [inside.back(), path]
		if not edges.has(key):
			edges[key] = {"from": inside.back(), "to": path, "found": found, "skipped_as_repeated": direct_only}
