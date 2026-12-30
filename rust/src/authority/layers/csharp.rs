//! `[layers.csharp]`: names from outside the repository, and whether Unity decides about assemblies.
use crate::{
    graph::{Role, Rule},
    policy_values::{self as values, refuse},
    types::FenceResult,
};
use serde::{Deserialize, Deserializer};
use std::collections::BTreeSet;

/// `"Name"`, or a table with the name and the GUID that references may use instead.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "Written")]
pub struct Assembly {
    pub name: String,
    pub guid: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged, expecting = "neither a name nor a table with exactly `name` and `guid`")]
enum Written {
    Name(String),
    Table(Identified),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identified {
    name: String,
    guid: String,
}

impl TryFrom<Written> for Assembly {
    type Error = String;

    fn try_from(written: Written) -> Result<Self, String> {
        let Identified { name, guid } = match written {
            Written::Name(name) => return Ok(Self { name, guid: None }),
            Written::Table(table) => table,
        };
        if guid.len() != 32 || !guid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("the GUID of {name:?} does not have 32 hexadecimal digits"));
        }
        Ok(Self { name, guid: Some(guid.to_ascii_lowercase()) })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Csharp {
    pub unity: bool,
    #[serde(deserialize_with = "sorted")]
    pub external_namespaces: Vec<String>,
    #[serde(deserialize_with = "sorted")]
    pub external_assemblies: Vec<Assembly>,
}

/// Another order is no other setting.
fn sorted<'de, D: Deserializer<'de>, T: Deserialize<'de> + Ord>(from: D) -> Result<Vec<T>, D::Error> {
    let mut list = Vec::<T>::deserialize(from)?;
    list.sort();
    Ok(list)
}

pub(super) fn validate(table: Option<&Csharp>, rules: &[Rule]) -> FenceResult<()> {
    if let Some(table) = table {
        values::list("layers.csharp.external_namespaces", &table.external_namespaces, false, values::namespace)?;
        assemblies(&table.external_assemblies)?;
        if !rules.iter().any(|rule| rule.langs.iter().any(|lang| lang == "csharp")) {
            return Err(refuse("layers.csharp", "no rule is for C#", "add a rule with `langs = [\"csharp\"]`, or remove the table"));
        }
    }
    let has_unity = table.is_some_and(|table| table.unity);
    for rule in rules {
        let key = |field: &str| format!("layers.forbid ({}).{field}", rule.id);
        let Some(field) = rule.from_role.map(|_| "from_role").or(rule.to_role.map(|_| "to_role")) else { continue };
        if !has_unity || rule.langs != ["csharp"] {
            let next = "write `langs = [\"csharp\"]` in the rule and `unity = true` in [layers.csharp]";
            return Err(refuse(&key(field), "only files of a Unity project have roles", next));
        }
        if rule.to_role.is_some() && rule.to.is_empty() {
            return Err(refuse(&key("to_role"), "needs `to`", "name the files with this role, such as `to = [\"Assets/**\"]`"));
        }
    }
    if !has_unity {
        return Ok(());
    }
    // Half of the family would look like the whole of it to a reader of the policy.
    let mut family: Vec<Rule> = rules.iter().filter(|rule| is_managed(rule)).cloned().collect();
    family.sort_by(|a, b| a.id.cmp(&b.id));
    for list in family.iter_mut().flat_map(|rule| [&mut rule.from, &mut rule.to, &mut rule.to_external]) {
        list.sort();
    }
    if !family.is_empty() && family != managed_rules() {
        let reason = "incomplete or conflicting managed unity- rules";
        let next = "remove the rules `unity-...`, and [layers.csharp] if no other rule is for C#; then `goodfence unity-import` \
            gives all of them again. Your own rules need another name";
        return Err(refuse("layers.forbid", reason, next));
    }
    Ok(())
}

fn assemblies(list: &[Assembly]) -> FenceResult<()> {
    const KEY: &str = "layers.csharp.external_assemblies";
    if list.len() > MAX_ASSEMBLIES {
        return Err(refuse(KEY, format!("has {} entries, at most {MAX_ASSEMBLIES} are read", list.len()), "remove those that no script uses"));
    }
    for assembly in list {
        let is_library = assembly.guid.is_none() && assembly.name.starts_with("dll:");
        let name = if is_library { assembly.name.clone() } else { format!("asm:{}", assembly.name) };
        values::package(KEY, "csharp", &name)?;
    }
    let mut seen = BTreeSet::new();
    let ids = list.iter().flat_map(|assembly| [Some(&assembly.name), assembly.guid.as_ref()]).flatten();
    match ids.into_iter().find(|id| !seen.insert(*id)) {
        Some(id) => Err(refuse(KEY, format!("names {id:?} twice"), "remove one of them")),
        None => Ok(()),
    }
}

const MAX_ASSEMBLIES: usize = 256;
/// The names of the rules that `unity-import` writes and nobody else may use.
const FAMILY: &str = "unity-";

/// Whether the rule has a name that only `unity-import` gives.
pub(crate) fn is_managed(rule: &Rule) -> bool {
    rule.id.starts_with(FAMILY)
}

/// The rules that keep tools and tests out of the shipped game, sorted by name.
pub(crate) fn managed_rules() -> [Rule; 4] {
    let roots = || vec!["Assets/**".to_owned(), "Packages/**".to_owned()];
    let rule = |name: &str, what: &str, to_role: Option<Role>, external: &[&str]| Rule {
        id: format!("{FAMILY}runtime-no-{name}"),
        langs: vec!["csharp".into()],
        from: roots(),
        from_role: Some(Role::Runtime),
        to_role,
        except_from: vec![],
        to: if to_role.is_some() { roots() } else { vec![] },
        to_external: external.iter().map(|name| name.to_string()).collect(),
        dev: true,
        waivable: false,
        reason: format!("Runtime code cannot depend on {what}."),
    };
    [
        rule("editor", "editor code", Some(Role::Editor), &[]),
        rule("editor-sdk", "editor APIs", None, &["asm:UnityEditor", "ns:UnityEditor"]),
        rule("test-sdk", "test APIs", None, &["asm:UnityEditor.TestRunner", "asm:UnityEngine.TestRunner", "dll:nunit.framework.dll", "ns:NUnit"]),
        rule("tests", "test code", Some(Role::Tests), &[]),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(text: &str) -> Rule {
        let common = "id = 'a'\nlangs = ['csharp']\nfrom = ['Assets/**']\nreason = 'r'\n";
        toml::from_str(&format!("{common}{text}")).unwrap()
    }
    fn table(text: &str) -> Result<Csharp, toml::de::Error> {
        toml::from_str(text)
    }

    #[test]
    fn a_namespace_is_checked_whether_unity_decides_or_not() {
        let rules = [rule("to = ['Tools/**']")];
        for unity in [false, true] {
            let check = |name: &str| validate(Some(&Csharp { unity, external_namespaces: vec![name.into()], ..Csharp::default() }), &rules);
            for (name, fine) in [
                ("System.Net", true), ("_A.\u{e9}t\u{e9}", true), ("", false), ("a..b", false), ("1a", false), ("a b", false), ("ns:System", false),
            ] {
                assert_eq!(check(name).is_ok(), fine, "{name:?}");
            }
        }
        assert!(validate(Some(&Csharp::default()), &[]).is_err());
    }

    #[test]
    fn an_assembly_is_a_name_or_a_name_with_its_guid() {
        let guid = "aB01".repeat(8);
        let rules = [rule("to = ['Tools/**']")];
        let fine = |list: &str| table(&format!("external_assemblies = [{list}]")).is_ok_and(|table| validate(Some(&table), &rules).is_ok());
        for list in ["'A', 'dll:A.dll'", &format!("{{ name = 'A', guid = '{guid}' }}, 'B'")] {
            assert!(fine(list), "{list}");
        }
        for list in [
            "''", "'../A'", "'A', 'A'", "'dll:A.exe'", "1", "{ name = 'A' }", "{ name = 'A', guid = 'x' }",
            &format!("{{ name = 'dll:A.dll', guid = '{guid}' }}"),
            &format!("{{ name = 'A', guid = '{guid}', more = 1 }}"),
            &format!("{{ name = 'A', guid = '{guid}' }}, {{ name = 'B', guid = '{}' }}", guid.to_lowercase()),
        ] {
            assert!(!fine(list), "{list}");
        }
        for list in ["external_assemblies", "external_namespaces"] {
            let of = |names: &str| table(&format!("{list} = [{names}]")).unwrap();
            assert_eq!(of("'B', 'A'"), of("'A', 'B'"));
            assert_ne!(of("'B', 'A'"), of("'A', 'B', 'C'"));
        }
    }

    #[test]
    fn roles_need_unity_and_c_sharp_alone() {
        let unity = Csharp { unity: true, ..Csharp::default() };
        let from = rule("to = ['Tools/**']\nfrom_role = 'runtime'");
        assert!(validate(Some(&unity), std::slice::from_ref(&from)).is_ok());
        assert!(validate(Some(&Csharp::default()), std::slice::from_ref(&from)).is_err());
        assert!(validate(None, std::slice::from_ref(&from)).is_err());
        assert!(validate(Some(&unity), &[Rule { langs: vec!["csharp".into(), "rust".into()], ..from }]).is_err());
        assert!(validate(Some(&unity), &[rule("to_external = ['asm:A']\nto_role = 'editor'")]).is_err());
    }

    #[test]
    fn the_managed_rules_come_together_and_unchanged() {
        let unity = Csharp { unity: true, ..Csharp::default() };
        let check = |rules: &[Rule]| validate(Some(&unity), rules).is_ok();
        let all = managed_rules();
        assert!(all.is_sorted_by_key(|rule| &rule.id));
        assert!(check(&all));
        let mut other = all.clone();
        other.reverse();
        assert!(check(&other));
        assert!(!check(&all[..3]));
        other[0].waivable = true;
        assert!(!check(&other));
        let own = Rule { id: "unity-own".into(), ..rule("to = ['Tools/**']") };
        assert!(!check(&[own]));
    }
}
