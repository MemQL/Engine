# The fresh-cluster check writes a pin for each image it exercises.
def roles: {
  engine: ["api", "database", "identity"],
  os: ["api", "identity", "sites", "workbench"]
};

def loopback_pin($project; $role):
  type == "string" and
  test("^(localhost|127\\.0\\.0\\.1)(:[0-9]+)?(/[a-z0-9]+([._-][a-z0-9]+)*)*/"
       + $project + "-" + $role + "@sha256:[0-9a-f]{64}\\z");

. as $receipt |
keys == (roles | keys) and
all(roles | to_entries[]; . as $project |
    ($receipt[$project.key] | keys) == $project.value and
    all($project.value[]; . as $role |
        $receipt[$project.key][$role] | loopback_pin($project.key; $role))) and
([.[][] | split("@")[1]] | unique | length) == 7
