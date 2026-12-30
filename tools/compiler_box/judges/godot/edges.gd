# Prints one JSON object per include between the shader files of the project.
extends SceneTree

func _init() -> void:
	var loader = load(get_script().resource_path.get_base_dir() + "/loader.gd").new()
	ResourceLoader.add_resource_format_loader(loader, true)
	for direct_only in [false, true]:
		loader.direct_only = direct_only
		for path in shaders("res://"):
			ResourceLoader.load(path)
	for edge in loader.edges.values():
		print("EDGE ", JSON.stringify(edge))
	print("END")
	quit()

func shaders(folder: String) -> Array[String]:
	var found: Array[String] = []
	for name in DirAccess.get_files_at(folder):
		if name.get_extension() in ["gdshader", "gdshaderinc"]:
			found.push_back(folder.path_join(name))
	for name in DirAccess.get_directories_at(folder):
		found.append_array(shaders(folder.path_join(name)))
	return found
