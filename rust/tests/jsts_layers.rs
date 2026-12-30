//! Where the imports of scripts lead. The expected owners are written by hand, from the rules of the compiler and of
//! node. Neither of them runs here.

use goodfence_native::{
    authority::layers::Layers,
    cfamily::extract::extract_cfamily,
    facts_types::{FileFacts, PaddedSource},
    graph::Rule,
    resolvers::{
        LayerError, Resolution, Sources, classify_source,
        ctx::{Ctx, Language, Listing, Read},
        jsts::Native,
    },
    types::FenceResult,
};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};

/// The files of a repository, and how often a manifest or a source was asked for.
struct Tree {
    files: BTreeMap<String, Vec<u8>>,
    links: Sources,
    reads: AtomicUsize,
}

impl Read for Tree {
    fn read(&self, paths: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>> {
        self.reads.fetch_add(paths.len(), Ordering::Relaxed);
        Ok(paths.iter().map(|path| self.files.get(*path).cloned()).collect())
    }
}

impl Tree {
    /// `text` has a line `+ path` before the content of each file, and `+ path -> target` for a link.
    fn new(text: &str) -> Self {
        let (mut files, mut links) = (BTreeMap::new(), Sources::new());
        for part in text.split("+ ").skip(1) {
            let (path, content) = part.split_once('\n').unwrap_or((part, ""));
            match path.split_once(" -> ") {
                Some((link, target)) => links.insert(link.to_owned(), target.trim().into()),
                None => files.insert(path.trim().to_owned(), content.trim().as_bytes().to_vec()),
            };
        }
        Self { files, links, reads: AtomicUsize::new(0) }
    }

    fn with(mut self, path: &str, content: impl Into<Vec<u8>>) -> Self {
        self.files.insert(path.into(), content.into());
        self
    }

    /// The facts of the scripts below `app`. The other files are there, but the policy leaves them out.
    fn facts(&self) -> Vec<FileFacts> {
        let read = |(path, raw): (&String, &Vec<u8>)| {
            let (dialect, role) = classify_source(path)?;
            let mut raw = raw.clone();
            path.starts_with("app/").then(|| extract_cfamily(&PaddedSource::from_vec(path, dialect, role, &mut raw)).unwrap())
        };
        self.files.iter().filter_map(read).collect()
    }

    fn answer(&self, rules: Vec<Rule>, links: &[&str]) -> FenceResult<Resolution> {
        let links: Vec<String> = links.iter().map(|link| link.to_string()).chain(self.links.keys().cloned()).collect();
        let modes = self.files.keys().map(|path| (path, 0o100_644)).chain(links.iter().map(|link| (link, 0o120_000)));
        let (files, listing) = (self.facts(), Listing { links: self.links.clone(), ..Listing::new(modes) });
        let cfg = Layers { forbid: rules, ..Layers::default() };
        let ctx = Ctx { files: &files, cfg: &cfg, listing: &listing, read: self, includes: &|_| true, unity: None };
        let mut out = Resolution::default();
        Native.layers(&ctx, &mut out, &mut Vec::new()).map(|()| out)
    }

    /// What a rule against these files and packages finds. The names of files have a `/` or an ending.
    fn found(&self, forbidden: &[&str]) -> Vec<String> {
        findings(&self.answer(vec![rule("no", forbidden)], &[]).unwrap())
    }

    /// The findings of one rule against everything, so its targets are all owners.
    fn owners(&self) -> Vec<String> {
        self.found(&["**"])
    }

    fn refusal(&self) -> String {
        self.answer(vec![rule("no", &["**"])], &[]).err().expect("a refusal").to_string()
    }
}

fn rule(id: &str, forbidden: &[&str]) -> Rule {
    let (to, to_external) = forbidden.iter().map(|name| name.to_string()).partition(|name: &String| name.contains(['/', '*']));
    let from = vec!["app/**".into()];
    Rule {
        id: id.into(),
        langs: vec!["jsts".into()],
        from,
        from_role: None,
        to_role: None,
        except_from: vec![],
        to,
        to_external,
        dev: true,
        waivable: false,
        reason: "Keep the boundary.".into(),
    }
}

fn findings(out: &Resolution) -> Vec<String> {
    out.layers.keys().map(|key| if key.kind == "unresolved" { "unresolved".into() } else { key.target.clone() }).collect()
}

fn causes(out: &Resolution) -> Vec<(&str, &str, Option<u32>)> {
    out.layer_errors.iter().map(|LayerError { path, cause, line, .. }| (path.as_str(), cause.as_str(), *line)).collect()
}

/// The name of a case, its files, the owner that the compiler reaches, and what a rule against that owner finds.
type Case = (&'static str, &'static str, &'static str, &'static str);

/// Owners that version 0.18.0 did not know.
const REACHED: &[Case] = &[
    ("paths-before-imports", "+ app/a.ts\nimport '#x';\n+ package.json\n{\"imports\":{\"#x\":\"./open/x.ts\"}}\n+ open/x.ts\n+ core/x.ts\n+ tsconfig.json\n{\"compilerOptions\":{\"paths\":{\"#x\":[\"./core/x\"]}}}", "core/x.ts", "core/x.ts"),
    ("paths-node-prefix", "+ app/a.ts\nimport 'node:fs';\n+ core/fs.ts\n+ tsconfig.json\n{\"compilerOptions\":{\"paths\":{\"node:*\":[\"./core/*\"]}}}", "core/fs.ts", "core/fs.ts"),
    ("paths-same-prefix-two-suffixes", "+ app/a.ts\nimport 'xxy';\n+ core/x.ts\n+ open/x.ts\n+ tsconfig.json\n{\"compilerOptions\":{\"paths\":{\"x*\":[\"./core/x\"],\"x*y\":[\"./open/x\"]}}}", "core/x.ts", "unresolved"),
    ("paths-child-base-url", "+ app/a.ts\nimport '@/x';\n+ core/x.ts\n+ base.json\n{\"compilerOptions\":{\"baseUrl\":\"./open\",\"paths\":{\"@/*\":[\"./*\"]}}}\n+ tsconfig.json\n{\"extends\":\"./base\",\"compilerOptions\":{\"baseUrl\":\"./core\"}}", "core/x.ts", "core/x.ts"),
    ("folder-package-main", "+ app/a.ts\nimport '../core/ui';\n+ core/ui/package.json\n{\"main\":\"./lib/start.js\"}\n+ core/ui/lib/start.js", "core/ui/lib/start.js", "core/ui/lib/start.js"),
    ("folder-package-main-js-to-ts", "+ app/a.ts\nimport '../core/ui';\n+ core/ui/package.json\n{\"main\":\"lib/start.js\"}\n+ core/ui/lib/start.ts", "core/ui/lib/start.ts", "core/ui/lib/start.ts"),
    ("folder-package-typings", "+ app/a.ts\nimport '../core/ui';\n+ core/ui/package.json\n{\"typings\":\"./lib/start\"}\n+ core/ui/lib/start.ts", "core/ui/lib/start.ts", "core/ui/lib/start.ts"),
    ("module-suffixes", "+ app/a.ts\nimport '../core/x';\n+ core/x.ios.ts\n+ tsconfig.json\n{\"compilerOptions\":{\"moduleSuffixes\":[\".ios\",\"\"]}}", "core/x.ios.ts", "core/x.ios.ts"),
    ("module-suffixes-through-paths", "+ app/a.ts\nimport '@x';\n+ core/x.ios.ts\n+ tsconfig.json\n{\"compilerOptions\":{\"moduleSuffixes\":[\".ios\"],\"paths\":{\"@x\":[\"./core/x\"]}}}", "core/x.ios.ts", "core/x.ios.ts"),
    ("package-typings", "+ app/a.ts\nimport 'ui';\n+ package.json\n{\"workspaces\":[\"core/*\"]}\n+ core/ui/package.json\n{\"name\":\"ui\",\"typings\":\"./lib/start.ts\"}\n+ core/ui/lib/start.ts", "core/ui/lib/start.ts", "core/ui/lib/start.ts"),
    ("package-types-versions", "+ app/a.ts\nimport 'ui/x';\n+ package.json\n{\"workspaces\":[\"core/*\"]}\n+ core/ui/package.json\n{\"name\":\"ui\",\"typesVersions\":{\">=4\":{\"*\":[\"./ts4/*\"]}}}\n+ core/ui/ts4/x.ts", "core/ui/ts4/x.ts", "core/ui/ts4/x.ts"),
    ("alias-workspace-protocol", "+ app/a.ts\nimport 'q';\n+ package.json\n{\"workspaces\":[\"core/*\"],\"dependencies\":{\"q\":\"workspace:ui@*\"}}\n+ core/ui/package.json\n{\"name\":\"ui\",\"main\":\"./x.js\"}\n+ core/ui/x.js", "core/ui/x.js", "core/ui/x.js"),
    ("alias-workspace-folder", "+ app/a.ts\nimport 'q';\n+ package.json\n{\"devDependencies\":{\"q\":\"workspace:./core/ui\"}}\n+ core/ui/package.json\n{\"main\":\"./x.js\"}\n+ core/ui/x.js", "core/ui/x.js", "core/ui/x.js"),
    ("alias-file-protocol", "+ app/a.ts\nimport 'q/x';\n+ app/package.json\n{\"dependencies\":{\"q\":\"file:../core/ui\"}}\n+ core/ui/package.json\n{}\n+ core/ui/x.js", "core/ui/x.js", "core/ui/x.js"),
    ("alias-npm-member", "+ app/a.ts\nimport 'q';\n+ package.json\n{\"workspaces\":[\"core/*\"],\"dependencies\":{\"q\":\"npm:ui@*\"}}\n+ core/ui/package.json\n{\"name\":\"ui\",\"main\":\"./x.js\"}\n+ core/ui/x.js", "core/ui/x.js", "unresolved"),
    ("alias-npm-package", "+ app/a.ts\nimport 'q';\n+ package.json\n{\"dependencies\":{\"q\":\"npm:react@18\"}}", "react", "unresolved"),
    ("nested-workspace-root", "+ app/a.ts\nimport 'ui';\n+ app/package.json\n{\"workspaces\":[\"core/*\"]}\n+ app/core/ui/package.json\n{\"name\":\"ui\",\"main\":\"./x.js\"}\n+ app/core/ui/x.js", "app/core/**", "app/core/ui/x.js"),
    ("root-index", "+ app/a.ts\nimport '..';\n+ index.ts", "index.ts*", "index.ts"),
];

/// Owners in the place of which version 0.18.0 said that it could not tell.
const REPAIRED: &[Case] = &[
    ("jsx-to-tsx", "+ app/a.ts\nimport '../core/x.jsx';\n+ core/x.tsx", "core/x.tsx", "core/x.tsx"),
    ("jsx-to-ts", "+ app/a.ts\nimport '../core/x.jsx';\n+ core/x.ts", "core/x.ts", "core/x.ts"),
    ("js-to-jsx", "+ app/a.ts\nimport '../core/x.js';\n+ core/x.jsx", "core/x.jsx", "core/x.jsx"),
    ("declaration-value-import", "+ app/a.ts\nimport '../core/x';\n+ core/x.d.ts", "core/x.d.ts", "core/x.d.ts"),
    ("declaration-through-paths", "+ app/a.ts\nimport '@x';\n+ core/x.d.ts\n+ tsconfig.json\n{\"compilerOptions\":{\"paths\":{\"@x\":[\"./core/x\"]}}}", "core/x.d.ts", "core/x.d.ts"),
    ("root-dirs", "+ app/a.ts\nimport './x';\n+ core/x.ts\n+ tsconfig.json\n{\"compilerOptions\":{\"rootDirs\":[\"app\",\"core\"]}}", "core/x.ts", "core/x.ts"),
    ("root-dirs-inherited", "+ app/a.ts\nimport './x';\n+ core/x.ts\n+ conf/base.json\n{\"compilerOptions\":{\"rootDirs\":[\"../app\",\"../core\"]}}\n+ tsconfig.json\n{\"extends\":\"./conf/base.json\"}", "core/x.ts", "core/x.ts"),
    ("paths-star-falls-to-package", "+ app/a.ts\nimport 'react';\n+ tsconfig.json\n{\"compilerOptions\":{\"paths\":{\"*\":[\"./types/*\"]}}}", "react", "react"),
];

/// Answers that version 0.18.0 gave as well.
const KEPT: &[Case] = &[
    ("js-beside-ts", "+ app/a.ts\nimport '../core/x.js';\n+ core/x.js\n+ core/x.ts", "core/x.ts", "unresolved"),
    ("paths-two-targets", "+ app/a.ts\nimport '@x';\n+ open/x.ts\n+ core/x.ts\n+ tsconfig.json\n{\"compilerOptions\":{\"paths\":{\"@x\":[\"./open/x\",\"./core/x\"]}}}", "core/x.ts", "unresolved"),
    ("exports-types", "+ app/a.ts\nimport 'ui';\n+ package.json\n{\"workspaces\":[\"core/*\"]}\n+ core/ui/package.json\n{\"name\":\"ui\",\"exports\":{\"types\":\"./t.ts\",\"default\":\"./x.js\"}}\n+ core/ui/t.ts\n+ core/ui/x.js", "core/ui/t.ts", "unresolved"),
    ("imports-with-conditions", "+ app/a.ts\nimport '#x';\n+ package.json\n{\"imports\":{\"#x\":{\"node\":\"node:fs\",\"default\":\"./core/x.js\"}}}\n+ core/x.js", "fs", "unresolved"),
    ("own-name", "+ app/a.ts\nimport 'me/x';\n+ package.json\n{\"name\":\"me\",\"exports\":{\"./*\":\"./core/*.js\"}}\n+ core/x.js", "core/x.js", "core/x.js"),
    ("left-out-file", "+ app/a.ts\nimport '../vendor/x';\n+ vendor/x.ts", "vendor/x.ts", "vendor/x.ts"),
];

/// Owners that the usual settings of a project decide, and entries that only some programs take.
const SETTLED: &[Case] = &[
    ("folder-module", "+ app/a.ts\nimport '../lib';\n+ lib/package.json\n{\"main\":\"./x.js\",\"module\":\"../core/x.js\"}\n+ lib/x.js\n+ lib/index.js\n+ core/x.js", "core/x.js", "unresolved"),
    ("folder-browser", "+ app/a.ts\nimport '../lib';\n+ lib/package.json\n{\"main\":\"./x.js\",\"browser\":\"../core/x.js\"}\n+ lib/x.js\n+ core/x.js", "core/x.js", "unresolved"),
    ("folder-module-not-built", "+ app/a.ts\nimport '../lib';\n+ lib/package.json\n{\"main\":\"./x.js\",\"module\":\"../core/x.js\"}\n+ lib/x.js", "core/**", "unresolved"),
    ("member-browser", "+ app/a.ts\nimport 'ui';\n+ package.json\n{\"workspaces\":[\"core/*\"]}\n+ core/ui/package.json\n{\"name\":\"ui\",\"main\":\"./x.js\",\"browser\":\"./web.js\"}\n+ core/ui/x.js\n+ core/ui/web.js", "core/ui/web.js", "unresolved"),
    ("capital-name", "+ app/a.ts\nimport 'React';\n+ package.json\n{\"dependencies\":{\"React\":\"1\"}}", "react", "unresolved"),
    ("capital-in-the-rule", "+ app/a.ts\nimport 'JSONStream';\n+ package.json\n{\"dependencies\":{\"JSONStream\":\"1\"}}", "JSONStream", "JSONStream"),
    ("capital-in-the-rule-unlisted", "+ app/a.ts\nimport 'JSONStream';\n+ package.json\n{}", "JSONStream", "JSONStream"),
    ("capital-name-unlisted", "+ app/a.ts\nimport 'React';\n+ package.json\n{}", "react", "unresolved"),
    ("alias-of-a-tool", "+ app/a.ts\nimport '$lib/x';\n+ package.json\n{\"devDependencies\":{\"@sveltejs/kit\":\"2\"}}\n+ tsconfig.json\n{\"extends\":\"./.svelte-kit/tsconfig.json\"}\n+ src/lib/x.ts", "src/lib/x.ts", "src/lib/x.ts"),
    ("alias-of-a-tool-moved", "+ app/a.ts\nimport '$lib/x';\n+ package.json\n{\"devDependencies\":{\"@sveltejs/kit\":\"2\"}}\n+ tsconfig.json\n{\"extends\":\"./.svelte-kit/tsconfig.json\"}\n+ svelte.config.js\nexport default { kit: { files: { lib: 'core' } } };\n+ core/x.ts\n+ src/lib/x.ts", "core/x.ts", "core/x.ts"),
    ("alias-in-the-configuration-of-a-tool", "+ app/a.ts\nimport '$db/x';\n+ package.json\n{\"devDependencies\":{\"@sveltejs/kit\":\"2\"}}\n+ tsconfig.json\n{\"extends\":\"./.svelte-kit/tsconfig.json\"}\n+ svelte.config.js\nexport default { kit: { alias: { $db: 'core' } } };\n+ core/x.ts", "core/x.ts", "core/x.ts"),
    ("alias-in-the-configuration-of-a-bundler", "+ app/a.ts\nimport '@/x';\n+ package.json\n{}\n+ vite.config.ts\nexport default { resolve: { alias: { '@': path.resolve(__dirname, './core') } } };\n+ core/x.ts\n+ lib/x.ts", "core/x.ts", "core/x.ts"),
    ("member-of-a-group", "+ app/a.ts\nimport 'ui';\n+ package.json\n{\"workspaces\":[\"kit/@(ui|x)\"]}\n+ kit/ui/package.json\n{\"name\":\"ui\",\"main\":\"./x.js\"}\n+ kit/ui/x.js", "kit/ui/x.js", "kit/ui/x.js"),
    ("address-in-an-import-map", "+ app/a.ts\nimport 'https://example.invalid/x.ts';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ deno.json\n{\"imports\":{\"https://example.invalid/x.ts\":\"./core/x.ts\"}}", "core/x.ts", "core/x.ts"),
    ("name-with-a-scheme-in-a-scope", "+ app/a.ts\nimport 'jsr:@me/x';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ deno.jsonc\n{\"scopes\":{\"./app/\":{\"jsr:@me/\":\"./core/\"}}} // map", "core/x.ts", "core/x.ts"),
    ("import-map-in-its-own-file", "+ app/a.ts\nimport 'jsr:x';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ deno.json\n{\"importMap\":\"./map.json\"}\n+ map.json\n{\"imports\":{\"jsr:x\":\"./core/x.ts\"}}", "core/x.ts", "core/x.ts"),
    ("listed-package-in-an-alias-list", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ vite.config.ts\nexport default { resolve: { alias: [{ find: 'react', replacement: '/core/x.ts' }] } };", "core/x.ts", "unresolved"),
    ("folder-in-an-alias-list", "+ app/a.ts\nimport 'ui/x';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ vite.config.ts\nexport default { resolve: { alias: [{ find: 'ui', replacement: path.resolve(__dirname, 'core') }] } };", "core/x.ts", "core/x.ts"),
    ("alias-list-with-a-pattern", "+ app/a.ts\nimport '~x';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ vite.config.ts\nexport default { resolve: { alias: [{ find: /^~/, replacement: '/core/' }] } };", "core/x.ts", "core/x.ts"),
    ("alias-in-a-loaded-configuration", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ vite.config.ts\nimport base from './conf/base';\nexport default mergeConfig(base, {});\n+ conf/base.ts\nexport default { resolve: { alias: { react: '/core/x.ts' } } };", "core/x.ts", "unresolved"),
    ("alias-of-webpack-for-one-name", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ config/webpack.dev.js\nmodule.exports = { resolve: { alias: { react$: path.join(__dirname, '../core/x') } } };", "core/x.ts", "unresolved"),
    ("folder-of-modules", "+ app/a.ts\nimport 'x';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ webpack.config.js\nmodule.exports = { resolve: { modules: [path.join(__dirname, 'core'), 'node_modules'] } };", "core/x.ts", "core/x.ts"),
    ("alias-that-next-adds", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ next.config.js\nmodule.exports = { webpack(c) { c.resolve.alias['react'] = join(__dirname, 'core/x')\nreturn c } };", "core/x.ts", "unresolved"),
    ("alias-of-babel", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ .babelrc\n{\"plugins\":[[\"module-resolver\",{\"alias\":{\"react\":\"./core/x\"}}]]}", "core/x.ts", "unresolved"),
    ("name-that-jest-maps", "+ app/a.ts\nimport 'jsr:x';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ jest.config.js\nmodule.exports = { moduleNameMapper: { '^jsr:(.*)$': '<rootDir>/core/$1' } };", "core/x.ts", "core/x.ts"),
    ("alias-of-metro", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ metro.config.js\nmodule.exports = { resolver: { extraNodeModules: { react: path.join(__dirname, 'core/x') } } };", "core/x.ts", "unresolved"),
    ("name-that-a-manifest-maps", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"},\"browser\":{\"react\":\"./core/x.ts\"}}\n+ core/x.ts", "core/x.ts", "unresolved"),
    ("package-that-a-manifest-overrides", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"},\"overrides\":{\"react\":\"file:./core\",\"left\":\"1\"}}\n+ core/index.ts", "core/index.ts", "unresolved"),
    ("suffixes-from-a-member", "+ app/a.ts\nimport '../core/x';\n+ core/x.web.ts\n+ package.json\n{\"workspaces\":[\"conf\"]}\n+ conf/package.json\n{\"name\":\"@me/conf\"}\n+ conf/base.json\n{\"compilerOptions\":{\"moduleSuffixes\":[\".web\"]}}\n+ tsconfig.json\n{\"extends\":\"@me/conf/base.json\"}", "core/x.web.ts", "core/x.web.ts"),
    ("suffixes-nobody-can-read", "+ app/a.ts\nimport '../core/x';\n+ core/x.ts\n+ core/x.web.ts\n+ tsconfig.json\n{\"extends\":\"settings\"}", "core/x.web.ts", "unresolved"),
    ("suffixes-nobody-can-read-beside-an-index", "+ app/a.ts\nimport '../core/x';\n+ core/x/index.ts\n+ core/x.ios.tsx\n+ tsconfig.json\n{\"extends\":\"settings\"}", "core/x.ios.tsx", "unresolved"),
    ("suffixes-nobody-can-read-of-an-index", "+ app/a.ts\nimport '../core/x';\n+ core/x.ts\n+ core/x/index.ios.tsx\n+ tsconfig.json\n{\"extends\":\"settings\"}", "core/x/index.ios.tsx", "unresolved"),
    ("suffixes-nobody-can-read-beside-a-package", "+ app/a.ts\nimport '../core/x';\n+ core/x/package.json\n{\"main\":\"./m.ts\"}\n+ core/x/m.ts\n+ core/x.ios.tsx\n+ tsconfig.json\n{\"extends\":\"settings\"}", "core/x.ios.tsx", "unresolved"),
    ("suffixes-nobody-can-read-of-an-entry", "+ app/a.ts\nimport '../core/x';\n+ core/x/package.json\n{\"types\":\"./m.d.ts\"}\n+ core/x/m.d.ts\n+ core/x/m.ios.d.ts\n+ tsconfig.json\n{\"extends\":\"settings\"}", "core/x/m.ios.d.ts", "unresolved"),
    ("suffixes-nobody-can-read-of-declarations", "+ app/a.ts\nimport '../core/x';\n+ core/x.d.ts\n+ core/x.ios.d.ts\n+ tsconfig.json\n{\"extends\":\"settings\"}", "core/x.ios.d.ts", "unresolved"),
    ("suffixes-nobody-can-read-of-declarations-of-a-module", "+ app/a.ts\nimport '../core/x.mjs';\n+ core/x.d.mts\n+ core/x.ios.d.mts\n+ tsconfig.json\n{\"extends\":\"settings\"}", "core/x.ios.d.mts", "unresolved"),
    ("suffixes-nobody-can-read-behind-a-link", "+ app/a.ts\nimport './lnk/x';\n+ app/lnk -> ../core\n+ core/x.ts\n+ core/x.ios.ts\n+ tsconfig.json\n{\"extends\":\"settings\"}", "core/x.ios.ts", "unresolved"),
    ("suffixes-nobody-can-read-by-the-name-of-a-link", "+ app/a.ts\nimport './lnk/x';\n+ app/lnk -> ../core\n+ core/x.ios.ts\n+ tsconfig.json\n{\"extends\":\"settings\"}", "app/lnk/**", "app/lnk/x.ios.ts"),
    ("suffixes-nobody-can-read-by-the-name-of-a-link-beside-another", "+ app/a.ts\nimport './lnk/x';\n+ app/lnk -> ../core\n+ core/x.ts\n+ core/x.ios.d.ts\n+ tsconfig.json\n{\"extends\":\"settings\"}", "app/lnk/*.ios.*", "unresolved"),
    ("jsx-source", "+ app/a.tsx\nexport const a = <p />;\n+ core/jsx-runtime.ts\n+ tsconfig.json\n{\"compilerOptions\":{\"jsx\":\"react-jsx\",\"jsxImportSource\":\"@ui\",\"paths\":{\"@ui/*\":[\"./core/*\"]}}}", "core/jsx-runtime.ts", "core/jsx-runtime.ts"),
    ("jsx-source-inherited", "+ app/a.tsx\nexport const a = <p />;\n+ conf/base.json\n{\"compilerOptions\":{\"jsxImportSource\":\"preact\"}}\n+ tsconfig.json\n{\"extends\":\"./conf/base.json\",\"compilerOptions\":{\"jsx\":\"react-jsx\"}}", "preact", "preact"),
    ("jsx-source-in-the-file", "+ app/a.tsx\n/** @jsxImportSource preact */\nexport const a = <p />;\n+ tsconfig.json\n{\"compilerOptions\":{\"jsx\":\"react-jsx\"}}", "preact", "preact"),
    ("jsx-source-of-the-compiler", "+ app/a.tsx\nexport const a = <p />;\n+ tsconfig.json\n{\"compilerOptions\":{\"jsx\":\"react-jsx\"}}", "react", "react"),
    ("extends-installed", "+ app/a.ts\nimport '@/x';\n+ core/x.ts\n+ node_modules/conf/base.json\n{\"compilerOptions\":{\"paths\":{\"@/*\":[\"../../core/*\"]}}}\n+ tsconfig.json\n{\"extends\":\"conf/base.json\"}", "core/x.ts", "core/x.ts"),
    ("extends-member", "+ app/a.ts\nimport '@/x';\n+ core/x.ts\n+ package.json\n{\"workspaces\":[\"conf\"]}\n+ conf/package.json\n{\"name\":\"@me/conf\"}\n+ conf/base.json\n{\"compilerOptions\":{\"paths\":{\"@/*\":[\"../core/*\"]}}}\n+ tsconfig.json\n{\"extends\":\"@me/conf/base.json\"}", "core/x.ts", "core/x.ts"),
    ("own-paths-beside-unread", "+ app/a.ts\nimport '@/x';\n+ core/x.ts\n+ tsconfig.json\n{\"extends\":\"@tsconfig/node20/tsconfig.json\",\"compilerOptions\":{\"paths\":{\"@/*\":[\"./core/*\"]}}}", "core/x.ts", "core/x.ts"),
    ("listed-package-beside-unread", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"devDependencies\":{\"react\":\"1\"}}\n+ tsconfig.json\n{\"extends\":\"@tsconfig/node20/tsconfig.json\"}", "react", "react"),
    ("module-of-node-beside-unread", "+ app/a.ts\nimport 'fs/promises';\n+ tsconfig.json\n{\"extends\":\"@tsconfig/node20/tsconfig.json\"}", "fs", "fs"),
    ("folder-of-the-settings", "+ app/a.ts\nimport '@/x';\n+ core/x.ts\n+ conf/base.json\n{\"compilerOptions\":{\"paths\":{\"@/*\":[\"${configDir}/core/*\"]}}}\n+ tsconfig.json\n{\"extends\":\"./conf/base.json\"}", "core/x.ts", "core/x.ts"),
    ("references-solution", "+ app/a.ts\nimport '@/x';\n+ core/x.ts\n+ tsconfig.json\n{\"files\":[],\"references\":[{\"path\":\"./tsconfig.app.json\"},{\"path\":\"./tsconfig.node.json\"}]}\n+ tsconfig.app.json\n{\"include\":[\"app\"],\"compilerOptions\":{\"paths\":{\"@/*\":[\"./core/*\"]}}}\n+ tsconfig.node.json\n{\"include\":[\"vite.config.ts\"]}", "core/x.ts", "core/x.ts"),
    ("references-beside-sources", "+ app/a.ts\nimport 'react';\n+ tsconfig.json\n{\"references\":[{\"path\":\"./lib\"}]}\n+ lib/tsconfig.json\n{}", "react", "react"),
    ("alias-falls-to-member", "+ app/a.ts\nimport 'ui/x';\n+ package.json\n{\"workspaces\":[\"core/*\"]}\n+ core/ui/package.json\n{\"name\":\"ui\"}\n+ core/ui/x.ts\n+ tsconfig.json\n{\"compilerOptions\":{\"paths\":{\"ui/*\":[\"./gone/*\"]}}}", "core/ui/x.ts", "core/ui/x.ts"),
    ("alias-falls-to-an-entry", "+ app/a.ts\nimport '#x';\n+ package.json\n{\"imports\":{\"#x\":\"./core/x.js\"}}\n+ core/x.js\n+ tsconfig.json\n{\"compilerOptions\":{\"paths\":{\"#x\":[\"./gone\"]}}}", "core/x.js", "core/x.js"),
    ("alias-falls-to-package", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"1\"}}\n+ tsconfig.json\n{\"compilerOptions\":{\"paths\":{\"react\":[\"./types/react\"]}}}", "react", "react"),
    ("alias-not-built", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"1\"}}\n+ tsconfig.json\n{\"compilerOptions\":{\"paths\":{\"react\":[\"./types/react\"]}}}", "types/**", "unresolved"),
    ("types-condition", "+ app/a.ts\nimport type { T } from 'ui';\n+ package.json\n{\"workspaces\":[\"core/*\"]}\n+ core/ui/package.json\n{\"name\":\"ui\",\"exports\":{\"types\":\"./t.ts\",\"default\":\"./x.js\"}}\n+ core/ui/t.ts\n+ core/ui/x.js", "core/ui/t.ts", "core/ui/t.ts"),
    ("types-of-tied-patterns", "+ app/a.ts\nimport type { T } from '@/x-key';\n+ core/x-key.ts\n+ lib/x.ts\n+ tsconfig.json\n{\"compilerOptions\":{\"paths\":{\"@/*\":[\"./core/*\"],\"@/*-key\":[\"./lib/*\"]}}}", "core/x-key.ts", "core/x-key.ts"),
    ("types-of-this-version", "+ app/a.ts\nimport 'ui/x';\n+ package.json\n{\"workspaces\":[\"core/*\"],\"devDependencies\":{\"typescript\":\"~5.9.3\"}}\n+ core/ui/package.json\n{\"name\":\"ui\",\"typesVersions\":{\"<5\":{\"*\":[\"./old/*\"]},\">=5\":{\"*\":[\"./new/*\"]}}}\n+ core/ui/old/x.d.ts\n+ core/ui/new/x.d.ts", "core/ui/new/x.d.ts", "core/ui/new/x.d.ts"),
    ("dependency-as-a-path", "+ app/a.ts\nimport 'q';\n+ package.json\n{\"dependencies\":{\"q\":\"./core\"}}\n+ core/package.json\n{\"main\":\"./x.js\"}\n+ core/x.js", "core/x.js", "core/x.js"),
    ("dependency-as-a-path-by-its-name", "+ app/a.ts\nimport 'q';\n+ package.json\n{\"dependencies\":{\"q\":\"link:./core\"}}\n+ core/package.json\n{\"main\":\"./x.js\"}\n+ core/x.js", "q", "unresolved"),
    ("member-not-built", "+ app/a.ts\nimport 'ui';\n+ package.json\n{\"workspaces\":[\"kit/*\"]}\n+ kit/ui/package.json\n{\"name\":\"ui\",\"main\":\"./dist/index.js\"}\n+ kit/ui/src/index.ts", "kit/ui/src/**", "unresolved"),
    ("dependency-not-built", "+ app/a.ts\nimport 'q';\n+ package.json\n{\"dependencies\":{\"q\":\"file:./made\"}}", "made/**", "unresolved"),
    ("member-under-the-name-of-a-path", "+ app/a.ts\nimport 'ui';\n+ package.json\n{\"workspaces\":[\"kit\"],\"dependencies\":{\"ui\":\"file:./core\"}}\n+ core/package.json\n{\"main\":\"./x.js\"}\n+ core/x.js\n+ kit/package.json\n{\"name\":\"ui\",\"main\":\"./x.js\"}\n+ kit/x.js", "kit/**", "unresolved"),
    ("member-without-a-name", "+ app/a.ts\nimport 'core'; import '@me/ui';\n+ package.json\n{\"workspaces\":[\"*\",\"kit/@me/*\"]}\n+ core/package.json\n{\"main\":\"./x.js\"}\n+ core/x.js\n+ kit/@me/ui/package.json\n{\"main\":\"./x.js\"}\n+ kit/@me/ui/x.js", "kit/**", "kit/@me/ui/x.js"),
    ("dependency-of-a-package-between", "+ app/in/a.ts\nimport 'q';\n+ app/in/package.json\n{}\n+ app/package.json\n{\"dependencies\":{\"q\":\"file:../core\"}}\n+ core/package.json\n{\"main\":\"./x.js\"}\n+ core/x.js", "core/x.js", "core/x.js"),
];

#[test]
fn an_owner_blocks_where_it_is_forbidden_and_passes_where_it_is_allowed() {
    for &(name, files, owner, finding) in [REACHED, REPAIRED, KEPT, SETTLED].into_iter().flatten() {
        let tree = Tree::new(files);
        assert_eq!(tree.found(&[owner]), [finding], "{name}");
        assert_eq!(tree.found(&["elsewhere/**"]), Vec::<String>::new(), "{name}-allowed");
        let out = tree.answer(vec![rule("no", &["elsewhere"])], &[]).unwrap();
        assert_eq!((findings(&out), causes(&out)), (vec![], vec![]), "{name}-allowed as a package");
    }
}

/// The compiler takes the path of its own settings, and the bundler asks its own aliases.
#[test]
fn an_alias_of_a_bundler_counts_beside_the_paths_of_the_compiler() {
    let project = |paths: &str, alias: &str, more: &str| {
        let options = format!("{{\"compilerOptions\":{{\"paths\":{{\"@/*\":[\"./{paths}/*\"]}}}}}}");
        format!("+ app/a.ts\nimport '@/x';\n+ tsconfig.json\n{options}\n+ vite.config.ts\nexport default {{ resolve: {{ alias: {{ '@': {alias} }} }} }};\n+ open/x.ts\n{more}")
    };
    for (files, forbidden, finding) in [
        (project("gone", "'./core'", "+ core/x.ts"), "core/**", "core/x.ts"),
        (project("open", "'./core'", "+ core/x.ts"), "core/**", "unresolved"),
        (project("open", "'./core'", ""), "core/**", "unresolved"),
        (project("open", "'react'", ""), "react", "unresolved"),
        (project("open", "'./open'", "+ core/x.ts"), "open/**", "open/x.ts"),
    ] {
        assert_eq!(Tree::new(&files).found(&[forbidden]), [finding], "{files}");
        assert_eq!(Tree::new(&files).found(&["elsewhere/**"]), Vec::<String>::new(), "{files}");
    }
    for alias in ["'./open'", "path.resolve(__dirname, 'open')", "folder"] {
        assert_eq!(Tree::new(&project("open", alias, "+ core/x.ts")).found(&["core/**"]), Vec::<String>::new(), "{alias}");
    }
}

#[test]
fn a_build_script_counts_only_if_it_names_a_bundler() {
    let project = |script: &str| format!("+ app/a.ts\nimport 'react';\n+ package.json\n{{\"dependencies\":{{\"react\":\"19\"}}}}\n+ core/x.ts\n{script}");
    for (script, found) in [
        ("+ build.ts\nfunction f(alias: string) { return alias; }", false),
        ("+ app/build.ts\nexport function resolvePath(p: string) { return p; }", false),
        ("+ build.ts\nimport { build } from 'esbuild';\nbuild({ alias: { react: './core/x.ts' } });", true),
        ("+ scripts/build.js\nrequire('esbuild').build({ alias: { react: '../core/x.ts' } });", true),
        ("+ build.ts\nBun.build({ plugins: [{ setup(b) { b.onResolve({}, go); } }] });", true),
        ("+ build.ts\nimport { go } from './tool';\ngo({ alias: { react: './core/x.ts' } });\n+ tool.ts\nexport { build as go } from 'esbuild';", true),
    ] {
        let expected: &[&str] = if found { &["unresolved"] } else { &[] };
        assert_eq!(Tree::new(&project(script)).found(&["core/**"]), expected, "{script}");
    }
}

#[test]
fn what_nobody_can_tell_is_unresolved_for_files_and_packages() {
    let tsconfig = |text: &str| format!("+ app/a.ts\nimport 'react';\n+ tsconfig.json\n{text}");
    let member = |text: &str| format!("+ app/a.ts\nimport 'ui';\n+ package.json\n{{\"workspaces\":[\"core/*\"]}}\n+ core/ui/x.js\n+ core/ui/package.json\n{text}");
    for (name, files) in [
        ("package-under-unread-settings", tsconfig("{\"extends\":\"@tsconfig/node20\"}")),
        ("package-under-settings-not-built", tsconfig("{\"extends\":\"./.nuxt/tsconfig.json\"}")),
        ("two-stars", tsconfig("{\"compilerOptions\":{\"paths\":{\"r*a*t\":[\"./app/*\"]}}}")),
        ("exports-null", member("{\"name\":\"ui\",\"exports\":null}")),
        ("exports-without-leaf", member("{\"name\":\"ui\",\"exports\":{\"./x\":\"./x.js\"}}")),
        ("exports-outside", member("{\"name\":\"ui\",\"exports\":\"./../../app/a.ts\"}")),
        ("star-without-pattern", member("{\"name\":\"ui\",\"exports\":\"./*\",\"main\":\"./x.js\"}")),
        ("exports-installed", member("{\"name\":\"ui\",\"exports\":\"./node_modules/x.js\"}")),
        ("unknown-entry", "+ app/a.ts\nimport '#x';\n+ package.json\n{\"imports\":{}}".into()),
        ("no-package", "+ app/a.ts\nimport '#x';".into()),
        ("computed", "+ app/a.ts\nconst p = 'react'; require(p);".into()),
        ("outside", "+ app/a.ts\nimport '../../x';".into()),
        ("loader-syntax", "+ app/a.ts\nimport 'raw!./x';".into()),
        ("link-outside", "+ app/a.ts\nimport 'q';\n+ package.json\n{\"dependencies\":{\"q\":\"link:../q\"}}".into()),
    ] {
        let tree = Tree::new(&files);
        for forbidden in ["elsewhere/**", "elsewhere"] {
            assert_eq!(tree.found(&[forbidden]), ["unresolved"], "{name}, {forbidden}");
        }
    }
}

/// The compiler takes types from a declaration, but the program still loads the package.
#[test]
fn a_declaration_or_a_new_way_to_a_file_does_not_free_the_package() {
    let options = |source: &str, options: &str| format!("+ app/a.ts\n{source}\n+ tsconfig.json\n{{\"compilerOptions\":{{{options}}}}}\n");
    let star = "\"paths\":{\"*\":[\"./types/*\"]}";
    for (files, forbidden, finding) in [
        (options("import 'react';", star) + "+ types/react.d.ts", "react", "unresolved"),
        (options("import 'react';", star) + "+ types/react.d.ts", "types/**", "types/react.d.ts"),
        (options("import 'react';", star) + "+ types/react.d.ts\n+ package.json\n{\"dependencies\":{\"react\":\"1\"}}", "types/**", "unresolved"),
        (options("import 'react';", star) + "+ types/react.d.ts\n+ package.json\n{\"dependencies\":{\"react\":\"1\"}}", "react", "unresolved"),
        (options("import 'react';", "\"baseUrl\":\"./types\"") + "+ types/react.d.ts", "react", "unresolved"),
        (options("import 'react';", "\"paths\":{\"react\":[\"./types/react.d.ts\"]}") + "+ types/react.d.ts", "react", "unresolved"),
        (options("import 'node:fs';", "\"paths\":{\"node:*\":[\"./types/*\"]}") + "+ types/fs.d.ts", "fs", "unresolved"),
        (options("import 'node:fs';", "\"paths\":{\"*\":[\"./core/x\"]}") + "+ core/x.ts", "fs", "unresolved"),
        (options("import 'react';", "\"baseUrl\":\"./core\"") + "+ core/react/package.json\n{\"main\":\"./x.js\"}\n+ core/react/x.js", "react", "unresolved"),
        (options("import type { T } from 'react';", star) + "+ types/react.d.ts", "types/**", "types/react.d.ts"),
        (options("import 'react';", "\"baseUrl\":\"./core\"") + "+ core/react.ts", "core/**", "core/react.ts"),
    ] {
        assert_eq!(Tree::new(&files).found(&[forbidden]), [finding], "{files} {forbidden}");
        assert_eq!(Tree::new(&files).found(&["elsewhere"]), Vec::<String>::new(), "{files}");
    }
}

#[test]
fn a_missing_file_is_unresolved_for_its_place_only() {
    for (files, place) in [
        ("+ app/a.ts\nimport './gone';", "app/**"),
        ("+ app/a.ts\nimport '#x';\n+ package.json\n{\"imports\":{\"#x\":\"./dist/x.js\"}}", "dist/**"),
        ("+ app/a.ts\nimport '@/x';\n+ tsconfig.json\n{\"compilerOptions\":{\"paths\":{\"@/*\":[\"./gone/*\"]}}}", "gone/**"),
        ("+ app/a.ts\nimport '../core/ui';\n+ core/ui/package.json\n{\"main\":\"./gone.js\"}", "core/**"),
        ("+ app/a.ts\nimport '../core/ui';\n+ core/ui/package.json\n{\"exports\":\"./x.js\"}\n+ core/ui/x.js", "core/ui/**"),
    ] {
        assert_eq!(Tree::new(files).found(&[place]), ["unresolved"], "{files}");
        for other in ["elsewhere/**", "elsewhere"] {
            assert_eq!(Tree::new(files).found(&[other]), Vec::<String>::new(), "{files}");
        }
    }
}

#[test]
fn a_broken_manifest_is_named_and_frees_nothing_that_depends_on_it() {
    let source = "+ app/a.ts\nimport 'react';\n";
    for (path, text, cause, line) in [
        ("package.json", "{\"workspaces\":[],}", "manifest-syntax", Some(1)),
        ("package.json", "{\"workspaces\":[1]}", "npm-workspaces", None),
        ("package.json", "{\"workspaces\":[\"../x\"]}", "workspace-pattern", None),
        ("package.json", "[]", "manifest-object", None),
        ("app/package.json", "{\n\"name\": {{ name }}\n}", "manifest-syntax", Some(2)),
        ("pnpm-workspace.yaml", "packages: [a", "pnpm-workspace-syntax", None),
        ("tsconfig.json", "{,}", "manifest-syntax", Some(1)),
        ("tsconfig.json", "{\"extends\":\"./tsconfig.json\"}", "tsconfig-extends-cycle", None),
        ("tsconfig.json", "{\"extends\":\"./../x\"}", "tsconfig-extends-outside", None),
        ("tsconfig.json", "{\"extends\":1}", "tsconfig-extends", None),
        ("tsconfig.json", "{\"compilerOptions\":1}", "tsconfig-options", None),
        ("tsconfig.json", "{\"compilerOptions\":{\"baseUrl\":\"../..\"}}", "tsconfig-base-url", None),
        ("tsconfig.json", "{\"compilerOptions\":{\"paths\":{\"a\":\"b\"}}}", "tsconfig-paths", None),
        ("tsconfig.json", "{\"compilerOptions\":{\"paths\":{},\"paths\":{}}}", "manifest-duplicate-key", None),
    ] {
        let tree = Tree::new(source).with(path, text);
        let out = tree.answer(vec![rule("no", &["elsewhere"])], &[]).unwrap();
        assert_eq!(causes(&out), [(path, cause, line)], "{text}");
        assert_eq!(findings(&out), ["unresolved"], "{path} {text}");
    }
    let tree = Tree::new(source).with("package.json", b"\xff".to_vec());
    assert_eq!(causes(&tree.answer(vec![rule("no", &["elsewhere"])], &[]).unwrap()), [("package.json", "manifest-decode", None)]);
    let linked = Tree::new(source).answer(vec![rule("no", &["elsewhere"])], &["package.json"]).unwrap();
    assert_eq!(causes(&linked), [("package.json", "manifest-read", None)]);
    assert_eq!(findings(&linked), ["unresolved"]);
    // The package may give the name another meaning than the root does, and a folder may have another entry.
    for (path, files) in [
        ("app/package.json", "+ app/a.ts\nimport 'q';\n+ package.json\n{\"dependencies\":{\"q\":\"workspace:./core/ui\"}}\n+ core/ui/package.json\n{\"main\":\"./x.js\"}\n+ core/ui/x.js"),
        ("core/ui/package.json", "+ app/a.ts\nimport '../core/ui';\n+ core/ui/index.js"),
        ("core/ui/package.json", "+ app/a.ts\nimport 'ui';\n+ package.json\n{\"workspaces\":[\"core/*\"]}\n+ core/ui/index.js"),
    ] {
        let out = Tree::new(files).with(path, "{").answer(vec![rule("no", &["elsewhere"])], &[]).unwrap();
        assert_eq!((causes(&out), findings(&out)), (vec![(path, "manifest-syntax", Some(1))], vec!["unresolved".into()]), "{files}");
    }
    // Nothing in `app` depends on it.
    let tree = Tree::new(source).with("other/package.json", "{").with("other/tsconfig.json", "{");
    assert_eq!(tree.found(&["react"]), ["react"]);
}

#[test]
fn work_without_a_bound_ends_the_check() {
    let deep = |n: usize| "[".repeat(n);
    let many = |n: usize| (0..n).map(|i| format!("\"./d{i}\"")).collect::<Vec<_>>().join(",");
    let options = |key: &str, n: usize| format!("{{\"compilerOptions\":{{\"{key}\":[{}]}}}}", many(n));
    let react = "+ app/a.ts\nimport 'react';";
    let entry = "+ app/a.ts\nimport '#a';";
    for (files, path, text, cause) in [
        (react, "package.json", deep(200_000), "manifest-depth-cap"),
        (react, "tsconfig.json", deep(200_000), "manifest-depth-cap"),
        (react, "tsconfig.json", " ".repeat((1 << 20) + 1), "manifest-byte-cap"),
        (react, "tsconfig.json", options("rootDirs", 10_000), "layer-candidate-cap"),
        (react, "tsconfig.json", options("moduleSuffixes", 10_000), "layer-candidate-cap"),
        (entry, "package.json", "{\"imports\":{\"#a\":\"#a\"}}".into(), "layer-redirect-cap"),
        (entry, "package.json", "{\"imports\":{\"#a\":[\"#a\",\"#a\"]}}".into(), "layer-redirect-cap"),
    ] {
        let refusal = Tree::new(files).with(path, text).refusal();
        assert!(refusal.contains(cause), "{refusal}");
    }
    let long = format!("import '{}';", "a".repeat(8193));
    assert!(Tree::new("").with("app/a.ts", long).refusal().contains("layer-operand-cap"));

    let chain = |n: usize| {
        let link = |tree: Tree, i: usize| tree.with(&format!("c{i}.json"), format!("{{\"extends\":\"./c{}.json\"}}", i + 1));
        let tree = Tree::new(react).with("tsconfig.json", "{\"extends\":\"./c0.json\"}");
        (0..n).fold(tree, link).with(&format!("c{n}.json"), "{}")
    };
    assert_eq!(chain(7).found(&["react"]), ["react"]);
    let extends_cap = chain(8).refusal();
    assert!(extends_cap.starts_with("goodfence-layer-input-integrity: ") && extends_cap.contains("tsconfig-extends-cap"), "{extends_cap}");
    assert!(!extends_cap.contains("goodfence-baseline-invalid"), "{extends_cap}");
}

#[test]
fn an_import_with_too_many_answers_is_unresolved_alone() {
    let many = |n: usize| (0..n).map(|i| format!("\"./d{i}\"")).collect::<Vec<_>>().join(",");
    let list = vec!["\"pkg\""; 257].join(",");
    let loads: String = (0..2000).map(|i| format!("require('./m{i}');")).collect();
    for (import, path, text) in [
        ("#a", "package.json", format!("{{\"imports\":{{\"#a\":[{list}]}}}}")),
        ("../d0/y", "tsconfig.json", format!("{{\"compilerOptions\":{{\"rootDirs\":[{0}],\"moduleSuffixes\":[{0}]}}}}", many(256))),
        ("react", "jest.config.js", loads),
    ] {
        let source = format!("import '{import}'; import '../core/x';");
        let out = Tree::new("+ core/x.ts\n+ d0/x.ts").with("app/a.ts", source).with(path, text).answer(vec![rule("no", &["core/**"])], &[]).unwrap();
        let found: Vec<_> = out.layers.keys().map(|key| (key.kind.as_str(), key.target.clone())).collect();
        assert_eq!(found, [("path", "core/x.ts".into()), ("unresolved", format!("[\"js-import\",\"{import}\"]"))], "{import}");
    }
}

#[test]
fn configurations_that_agree_do_not_add_up() {
    let tree = |options: &dyn Fn(usize) -> String| {
        let references: Vec<_> = (0..30).map(|i| format!("{{\"path\":\"./p{i}\"}}")).collect();
        let targets: Vec<_> = (0..10).map(|i| format!("\"./core/x{i}.ts\"")).collect();
        let tree = Tree::new("+ app/a.ts\nimport '#a';")
            .with("tsconfig.json", format!("{{\"files\":[],\"references\":[{}]}}", references.join(",")))
            .with("package.json", format!("{{\"imports\":{{\"#a\":[{}]}}}}", targets.join(",")));
        let tree = (0..10).fold(tree, |tree, i| tree.with(&format!("core/x{i}.ts"), ""));
        (0..30).fold(tree, |tree, i| tree.with(&format!("p{i}/tsconfig.json"), options(i)))
    };
    let all: Vec<_> = (0..10).map(|i| format!("core/x{i}.ts")).collect();
    assert_eq!(tree(&|_| "{}".into()).found(&["core/**"]), all);
    // What each of them says otherwise still counts, also beyond the limit.
    let other = |i: usize| {
        let targets: Vec<_> = (0..10).map(|j| format!("\"./y{i}-{j}\"")).collect();
        format!("{{\"compilerOptions\":{{\"paths\":{{\"#a\":[{}]}}}}}}", targets.join(","))
    };
    assert_eq!(tree(&other).found(&["core/**"]), ["unresolved"]);
}

#[test]
fn a_configuration_that_builds_on_another_one_has_its_names_too() {
    let tree = |base: &str| {
        let own = "const base = require('./base.cjs'); module.exports = { moduleNameMapper: { ...base.moduleNameMapper, '^(\\\\.{1,2}/.*)\\\\.js$': '$1' } };";
        Tree::new("+ app/a.ts\nimport 'react/x.js';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts").with("jest.config.js", own).with("base.cjs", base)
    };
    assert_eq!(tree("module.exports = { moduleNameMapper: { '^a$': 'b' } };").found(&["core/**"]), Vec::<String>::new());
    let mapped = tree("module.exports = { moduleNameMapper: { '^react/x.js$': '<rootDir>/core/x' } };");
    assert_eq!(mapped.found(&["core/**"]), ["unresolved"]);
    assert_eq!(tree("module.exports = { moduleNameMapper: made() };").found(&["core/**"]), ["unresolved"]);
}

#[test]
fn a_declaration_named_after_the_finished_script_leads_to_its_source() {
    let found = |types: &str, source: &str| {
        let ui = format!("{{\"name\":\"ui\",\"exports\":{{\"./foo\":{{\"types\":\"./dist/{types}\"}}}}}}");
        let tree = Tree::new("+ app/a.ts\nimport type { T } from 'ui/foo';\n+ package.json\n{\"workspaces\":[\"ui\"]}\n+ ui/src/secret.ts");
        tree.with("ui/package.json", ui).with(&format!("ui/src/{source}"), "").found(&["**/secret*"])
    };
    for (types, source) in [("foo.js.d.ts", "foo.js"), ("foo.js.d.ts", "foo.ts"), ("foo.ts.d.ts", "foo.ts"), ("foo.mjs.d.mts", "foo.mjs"), ("foo.vue.d.ts", "foo.vue")] {
        assert_eq!(found(types, source), Vec::<String>::new(), "{types} of {source}");
    }
    // Without a source of this name it may come from any file of the package.
    for (types, source) in [("foo.js.d.ts", "other.js"), ("foo.made.d.ts", "foo.ts"), ("secret.js.d.ts", "foo.js")] {
        assert_eq!(found(types, source), ["unresolved"], "{types} beside {source}");
    }
}

#[test]
fn an_edge_has_the_place_and_the_spelling_of_the_request() {
    let tree = Tree::new("+ core/x.ts").with("app/a.ts", "// é\r\nimport '../core/x'; const y = require('../core/x');\r\n");
    let out = tree.answer(vec![rule("no", &["core/**"]), rule("other", &["core/x.ts*"])], &[]).unwrap();
    let sites: Vec<_> = out.layers.values().flatten().map(|site| (site.0, site.1, site.2.as_str(), site.3.as_str())).collect();
    let expected = [(2, 5, "js-import", "value"), (2, 35, "js-load", "require")];
    assert_eq!(sites, [expected, expected].concat());
    let count = &out.counts["no"];
    assert_eq!((count.sources, count.references, count.unresolved), (1, 2, 0));
    assert_eq!(count.owners.iter().next(), Some(&("excluded_path".into(), "core/x.ts".into())));
    assert!(out.evidence.values().all(|text| text.contains("owner: path 'core/x.ts'")), "{:?}", out.evidence);
}

#[test]
fn every_owner_counts_and_not_the_first_alone() {
    let tree = Tree::new("+ app/a.ts\nimport '../core/x';\n+ core/x.ts\n+ core/x.js\n+ core/x/index.mts\n+ core/x/package.json\n{\"main\":\"m.js\"}\n+ core/x/m.cts\n+ core/x/m.ts");
    assert_eq!(tree.owners(), ["core/x.js", "core/x.ts", "core/x/index.mts", "core/x/m.ts"]);
}

#[test]
fn packages_of_all_lists_count_and_the_nearest_options_win() {
    let tree = |list: &str| Tree::new("+ app/a.ts\nimport 'same';\n+ package.json\n{\"workspaces\":{\"packages\":[\"npm/*\"]}}\n+ npm/a/package.json\n{\"name\":\"same\"}\n+ npm/a/index.js\n+ core/yes/package.json\n{\"name\":\"same\"}\n+ core/yes/index.js\n+ core/no/package.json\n{\"name\":\"gone\"}")
        .with("pnpm-workspace.yaml", list);
    for list in ["packages: # list\n  - 'core/*'\n  - \"!core/no\"  # omit\n", "packages: ['core/*', '!core/no',]\n"] {
        assert_eq!(tree(list).owners(), ["core/yes/index.js", "npm/a/index.js"], "{list}");
    }
    let tree = Tree::new("+ core/exact.ts\n+ core/long.ts\n+ core/short.ts\n+ core/config.ts\n+ app/jsconfig.json\nnot read")
        .with("app/a.ts", "import 'xy'; import 'x/long/1'; import 'x/1'; import 'https://a/b';")
        .with("app/tsconfig.json", "{ // comment\n\"compilerOptions\": {\"paths\": {\"xy\": [\"../core/exact\",], \"x*\": [\"../core/gone\"], \"x/*\": [\"../core/short\"], \"x/long/*\": [\"../core/long\"], /* https */ \"https://a/*\": [\"../core/config\"],},},}")
        .with("tsconfig.json", "{");
    assert_eq!(tree.owners(), ["core/config.ts", "core/exact.ts", "core/long.ts", "core/short.ts"]);
}

#[test]
fn the_reads_grow_with_the_files() {
    let reads = |sources: usize| {
        let aliases: Vec<_> = (0..100).map(|i| format!("\"@{i}/*\":[\"./core/{i}/*\"]")).collect();
        let mut tree = Tree::new("+ package.json\n{\"workspaces\":[\"core/*\"]}")
            .with("tsconfig.json", format!("{{\"compilerOptions\":{{\"paths\":{{{}}}}}}}", aliases.join(",")));
        for i in 0..sources {
            let text = format!("import './f{}'; import '@{}/x'; import 'react';", (i + 1) % sources, i % 100);
            tree = tree.with(&format!("app/d{}/f{i}.ts", i % 50), text);
        }
        tree.answer(vec![rule("no", &["elsewhere"])], &[]).unwrap();
        tree.reads.load(Ordering::Relaxed)
    };
    let (few, many) = (reads(100), reads(1000));
    assert!(many <= 11 * few, "{few} reads for 100 files, {many} for 1000");
}

/// No spelling of a rule, no build and no test beside a source may block an import that cannot get there.
#[test]
fn what_may_be_there_blocks_only_the_rule_for_its_place() {
    let unread = "+ tsconfig.json\n{\"extends\":\"@tsconfig/node20/tsconfig.json\"}";
    for files in [
        format!("+ app/a.ts\nimport './b'; import 'node:fs'; import '#x';\n+ app/b.ts\n+ core/x.ts\n+ package.json\n{{\"imports\":{{\"#x\":\"./app/b.ts\"}}}}\n{unread}"),
        format!("+ app/a.ts\nimport '../lib/x';\n+ lib/x.ts\n+ lib/x.test.ts\n+ lib/x.d.ts\n{unread}"),
        format!("+ app/a.ts\nimport '../lib/x'; import '../lib/y';\n+ lib/x.ts\n+ lib/x.test.ts\n+ lib/x.ios.test.ts\n+ lib/xy.ios.ts\n+ lib/y/index.ts\n+ lib/y/x.ios.ts\n+ lib/y.server.d.ts\n{unread}"),
        "+ app/a.ts\nimport 'ui'; import 'ui/part'; import 'q';\n+ package.json\n{\"workspaces\":[\"kit/*\"],\"dependencies\":{\"q\":\"file:./made\"}}\n+ kit/ui/package.json\n{\"name\":\"ui\",\"main\":\"./dist/index.js\"}\n+ kit/ui/src/index.ts\n+ core/x.ts".into(),
        "+ app/a.tsx\nexport const a = <p />;\n+ core/jsx-runtime.ts\n+ tsconfig.json\n{\"compilerOptions\":{\"jsx\":\"react\"}}".into(),
        "+ app/a.ts\nexport const a = 1;\n+ tsconfig.json\n{\"compilerOptions\":{\"jsx\":\"react-jsx\",\"jsxImportSource\":\"preact\"}}".into(),
    ] {
        for forbidden in ["core/**", "lib/x.test.ts", "**/*.ios.*", "**/*.server.*", "preact", "react"] {
            assert_eq!(Tree::new(&files).found(&[forbidden]), Vec::<String>::new(), "{files} {forbidden}");
        }
    }
}

/// An import that nobody can resolve passes a rule for a folder that it cannot reach.
#[test]
fn what_cannot_reach_a_folder_passes_its_rule() {
    for (name, files) in [
        ("a listed package under a workspace file without a list", "+ app/a.ts\nimport 'immer';\n+ package.json\n{\"devDependencies\":{\"immer\":\"10\"}}\n+ pnpm-workspace.yaml\nminimumReleaseAge: 1440\n+ core/x.ts"),
        ("a workspace list that nobody can read names packages of the repository only", "+ app/a.ts\nimport 'immer';\n+ package.json\n{\"dependencies\":{\"immer\":\"10\"}}\n+ pnpm-workspace.yaml\npackages: *all\n+ core/package.json\n{\"name\":\"core\"}\n+ core/x.ts"),
        ("a listed package under settings that are gone", "+ app/a.ts\nimport 'react'; import 'react/x';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ tsconfig.json\n{\"extends\":\"./gone\"}\n+ core/react/x.ts\n+ core/package.json\n{\"name\":\"react\"}"),
        ("a package beside the ones that a group names", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"workspaces\":[\"kit/@(ui|x)\"],\"dependencies\":{\"react\":\"19\"}}\n+ core/package.json\n{\"name\":\"react\"}\n+ core/index.js"),
        ("a package outside the folder of a pattern that nobody can read", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"workspaces\":[\"kit/[u]*\"],\"dependencies\":{\"react\":\"19\"}}\n+ core/package.json\n{\"name\":\"react\"}\n+ core/index.js"),
        ("an unlisted name where the settings hide only the start of names", "+ app/a.ts\nimport 'zod';\n+ package.json\n{}\n+ tsconfig.json\n{\"extends\":\"@tsconfig/node20\",\"compilerOptions\":{\"paths\":{\"@/*\":[\"./app/*\"]}}}\n+ core/x.ts"),
        ("a package that no manifest lists, elsewhere", "+ app/a.ts\nimport 'widget/gone';\n+ package.json\n{}\n+ lib/package.json\n{\"name\":\"widget\",\"exports\":{}}\n+ core/widget.json\n{}"),
        ("a package beside an alias with an unreadable path", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ vite.config.ts\nexport default { resolve: { alias: { '@': made } } };"),
        ("a module of an installed plugin", "+ app/a.ts\nimport 'virtual:pwa-register';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ vite.config.ts\nimport { VitePWA } from 'vite-plugin-pwa';\nexport default { plugins: [VitePWA()] };"),
        ("a package beside a pattern for styles", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ jest.config.js\nmodule.exports = { moduleNameMapper: { '\\\\.(css|less)$': 'proxy' } };"),
        ("a folder in an alias list with a file below it", "+ app/a.ts\nimport 'ui/x';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ vite.config.ts\nexport default { resolve: { alias: [{ find: 'ui', replacement: '/lib' }] } };\n+ lib/x.ts"),
        ("a package from a register of Deno", "+ app/a.ts\nimport '@std/x';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ deno.json\n{\"imports\":{\"@std/x\":\"jsr:@std/x@1\"}}"),
        ("the folders of a tool that writes the settings", "+ app/a.ts\nimport '$lib/x'; import '$lib/made/x'; import './$types'; import './x';\n+ package.json\n{\"devDependencies\":{\"@sveltejs/kit\":\"2\"}}\n+ tsconfig.json\n{\"extends\":\"./.svelte-kit/tsconfig.json\"}\n+ src/lib/x.ts\n+ core/x.ts\n+ core/made/x.ts"),
        ("the folders of a tool that writes several settings", "+ app/a.ts\nimport '~/x'; import '@/gone'; import '~~/shared/x'; import '#shared/x'; import '#components'; import 'h3';\n+ package.json\n{\"dependencies\":{\"nuxt\":\"4\"}}\n+ tsconfig.json\n{\"files\":[],\"references\":[{\"path\":\"./.nuxt/tsconfig.app.json\"}]}\n+ app/x.ts\n+ shared/x.ts\n+ core/x.ts\n+ core/gone.ts"),
        ("modules and aliases of a generated configuration", "+ app/a.ts\nimport '$app/stores'; import '$env/static/private'; import '$lib/ok'; import '$lib'; import './$types';\n+ package.json\n{\"devDependencies\":{\"@sveltejs/kit\":\"2\"}}\n+ tsconfig.json\n{\"extends\":\"./.svelte-kit/tsconfig.json\"}\n+ lib/ok.ts\n+ lib/index.ts\n+ core/stores.ts\n+ core/x.ts"),
        ("modules of a generated configuration that are entries", "+ app/a.ts\nimport '#imports'; import '#app/x';\n+ package.json\n{\"dependencies\":{\"nuxt\":\"3\"}}\n+ tsconfig.json\n{\"extends\":\"./.nuxt/tsconfig.json\"}\n+ core/x.ts"),
        ("names with a scheme", "+ app/a.ts\nimport 'bun:test'; import 'cloudflare:workers'; import 'npm:chalk@5'; import 'https://deno.land/x.ts'; import 'virtual:x';\n+ core/x.ts"),
        ("a request for a bundler", "+ app/a.ts\nimport './b.ts?raw'; import './b?worker';\n+ app/b.ts\n+ core/x.ts"),
        ("an alias of a bundler", "+ app/a.ts\nimport '@/ok'; import '/ok.js';\n+ package.json\n{}\n+ lib/ok.ts\n+ core/x.ts"),
        ("a file that a build makes", "+ app/a.ts\nimport './gone'; import '@/made/client';\n+ tsconfig.json\n{\"compilerOptions\":{\"paths\":{\"@/*\":[\"./app/*\"]}}}\n+ core/x.ts"),
        ("a package that is not built beside its source", "+ app/a.ts\nimport 'ui';\n+ package.json\n{\"workspaces\":[\"core/*\"]}\n+ core/ui/package.json\n{\"name\":\"ui\",\"main\":\"./dist/index.js\"}\n+ core/ui/src/index.ts\n+ core/ui/src/inner/x.ts"),
        ("a loader that is a parameter", "+ app/a.ts\ndefine(function (require) { require('react'); });\n+ core/x.ts"),
        ("a workspace that leads up", "+ app/a.ts\nimport 'react';\n+ app/package.json\n{\"workspaces\":[\"../lib/*\"],\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts"),
    ] {
        let forbidden = if name.contains("beside its source") { "core/ui/src/inner/**" } else { "core/**" };
        let out = Tree::new(files).answer(vec![rule("no", &[forbidden])], &[]).unwrap();
        assert_eq!((findings(&out), causes(&out)), (vec![], vec![]), "{name}");
    }
}

#[test]
fn settings_that_are_not_in_the_repository_are_named_once() {
    let sources = "+ app/a.ts\nimport 'react';\n+ app/b.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ tsconfig.json\n";
    let notices = |parent: &str| {
        let tree = Tree::new(&format!("{sources}{{\"extends\":\"{parent}\"}}"));
        let out = tree.answer(vec![rule("no", &["core/**"]), rule("other", &["lib/**"])], &[]).unwrap();
        assert_eq!((findings(&out), causes(&out)), (vec![], vec![]));
        out.notices
    };
    let [notice] = &notices("./.svelte-kit/tsconfig.json")[..] else { panic!("one notice") };
    assert!(notice.starts_with("tsconfig.json extends \"./.svelte-kit/tsconfig.json\", which is not"), "{notice}");
    // An installed package is not in the repository of any project.
    assert_eq!(notices("@tsconfig/node20/tsconfig.json"), Vec::<String>::new());
}

/// Settings that are gone or changed do not open a way to a folder.
#[test]
fn what_may_reach_a_folder_does_not_pass_its_rule() {
    for (name, files, finding) in [
        ("an alias in settings that are gone", "+ app/a.ts\nimport '@b/x';\n+ package.json\n{}\n+ tsconfig.json\n{\"extends\":\"./gone\"}\n+ core/x.ts", "unresolved"),
        ("a name in settings that are gone", "+ app/a.ts\nimport 'secret';\n+ package.json\n{}\n+ tsconfig.json\n{\"extends\":\"./gone\"}\n+ core/x.ts", "unresolved"),
        ("an alias without settings", "+ app/a.ts\nimport '@b/x';\n+ package.json\n{}\n+ core/x.ts", "unresolved"),
        ("an alias for an index in settings that are gone", "+ app/a.ts\nimport '@app/index';\n+ package.json\n{}\n+ tsconfig.json\n{\"extends\":\"./gone\"}\n+ app/index.ts\n+ core/index.ts", "unresolved"),
        ("an alias in settings that are gone beside a longer path", "+ app/a.ts\nimport '@app/x';\n+ package.json\n{}\n+ tsconfig.json\n{\"extends\":\"./gone\"}\n+ lib/app/x.ts\n+ core/y.ts", "unresolved"),
        ("an alias of a bundler beside a longer path", "+ app/a.ts\nimport '@app/x';\n+ package.json\n{}\n+ lib/app/x.ts\n+ core/x.ts", "unresolved"),
        ("joined folders beside a longer path", "+ app/a.ts\nimport './in/x';\n+ tsconfig.json\n{\"extends\":\"./gone\"}\n+ lib/in/x.ts\n+ core/x.ts", "unresolved"),
        ("an alias that a program makes", "+ app/a.ts\nimport '$lib/x';\n+ package.json\n{\"devDependencies\":{\"@sveltejs/kit\":\"2\"}}\n+ tsconfig.json\n{\"extends\":\"./.svelte-kit/tsconfig.json\"}\n+ svelte.config.js\nexport default { kit: { alias } };\n+ src/lib/x.ts\n+ core/x.ts", "unresolved"),
        ("a module that a plugin of the project makes", "+ app/a.ts\nimport 'virtual:x';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ vite.config.ts\nexport default { plugins: [{ resolveId(id) { return id === 'virtual:x' ? '/core/x.ts' : null } }] };", "unresolved"),
        ("a listed package beside a plugin of the project", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ vite.config.ts\nexport default { plugins: [{ resolveId(id) { return id === 'virtual:x' ? '/core/x.ts' : null } }] };", "unresolved"),
        ("a plugin in a file of its own", "+ app/a.ts\nimport 'virtual:x';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ vite.config.ts\nimport x from './conf/x';\nexport default { plugins: [x] };\n+ conf/x.ts\nexport default { resolveId(id) { return id === 'virtual:x' ? '/core/x.ts' : null } };", "unresolved"),
        ("a listed package with an alias that a program makes", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ vite.config.ts\nexport default { resolve: { alias: [{ find: 'react', replacement: made }] } };", "unresolved"),
        ("a listed package beside aliases that a program makes", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ rollup.config.js\nexport default { plugins: [alias({ entries: made })] };", "unresolved"),
        ("a listed package beside a hook of esbuild", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ build.mjs\nbuild({ plugins: [{ setup(b) { b.onResolve({ filter: /x/ }, made) } }] });", "unresolved"),
        ("a listed package beside a hook of Metro", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ core/x.ts\n+ metro.config.js\nmodule.exports = { resolver: { resolveRequest: made } };", "unresolved"),
        ("a package that no manifest lists", "+ app/a.ts\nimport 'widget';\n+ package.json\n{}\n+ core/package.json\n{\"name\":\"widget\",\"main\":\"./x.js\"}\n+ core/x.js", "unresolved"),
        ("a package that a tool brings beside aliases that a program makes", "+ app/a.ts\nimport 'h3';\n+ package.json\n{\"dependencies\":{\"nuxt\":\"4\"}}\n+ tsconfig.json\n{\"extends\":\"./.nuxt/tsconfig.json\"}\n+ nuxt.config.ts\nexport default defineNuxtConfig({ alias: made });\n+ core/x.ts", "unresolved"),
        ("a package that no manifest lists, without the entry", "+ app/a.ts\nimport 'widget/gone';\n+ package.json\n{}\n+ core/package.json\n{\"name\":\"widget\",\"exports\":{\"./x\":\"./x.js\"}}\n+ core/x.js", "unresolved"),
        ("a package that no manifest lists, without one above", "+ app/a.ts\nimport 'widget/x';\n+ core/package.json\n{\"name\":\"widget\"}\n+ core/x.js", "unresolved"),
        ("an alias of a bundler", "+ app/a.ts\nimport '@/core/x';\n+ package.json\n{}\n+ core/x.ts", "unresolved"),
        ("an alias with an exact name", "+ app/a.ts\nimport '$secret';\n+ package.json\n{\"devDependencies\":{\"@sveltejs/kit\":\"2\"}}\n+ tsconfig.json\n{\"extends\":\"./.svelte-kit/tsconfig.json\"}\n+ core/x.ts", "unresolved"),
        ("joined folders in settings that are gone", "+ app/a.ts\nimport './x';\n+ tsconfig.json\n{\"extends\":\"./gone\"}\n+ core/x.ts", "unresolved"),
        ("an alias for a listed package", "+ app/a.ts\nimport 'react';\n+ package.json\n{\"dependencies\":{\"react\":\"19\"}}\n+ tsconfig.json\n{\"extends\":\"./gone\",\"compilerOptions\":{\"paths\":{\"react\":[\"./core/x\"]}}}\n+ core/x.ts", "core/x.ts"),
        ("an alias for a module that a framework makes", "+ app/a.ts\nimport '$app/y';\n+ package.json\n{\"devDependencies\":{\"@sveltejs/kit\":\"2\"}}\n+ tsconfig.json\n{\"extends\":\"./.svelte-kit/tsconfig.json\",\"compilerOptions\":{\"paths\":{\"$app/*\":[\"./core/*\"]}}}\n+ core/y.ts", "core/y.ts"),
        ("an alias with a scheme", "+ app/a.ts\nimport 'bun:x';\n+ tsconfig.json\n{\"compilerOptions\":{\"paths\":{\"bun:*\":[\"./core/*\"]}}}\n+ core/x.ts", "core/x.ts"),
        ("a file with a question mark", "+ app/a.ts\nimport '../core/x?y';\n+ core/x?y.ts", "unresolved"),
        ("a request for a bundler", "+ app/a.ts\nimport '../core/x.ts?raw';\n+ core/x.ts", "core/x.ts"),
        ("a path from the root of a disk", "+ app/a.ts\nimport '/home/me/core/x.js';\n+ core/x.ts", "unresolved"),
        ("the source of a package that is not built", "+ app/a.ts\nimport 'ui/x';\n+ package.json\n{\"workspaces\":[\"core/*\"]}\n+ core/ui/package.json\n{\"name\":\"ui\",\"exports\":{\"./*\":\"./dist/esm/*.js\"}}\n+ core/ui/src/x.ts", "unresolved"),
        ("a workspace list that nobody can read", "+ app/a.ts\nimport 'ui';\n+ package.json\n{\"dependencies\":{\"ui\":\"1\"}}\n+ pnpm-workspace.yaml\npackages: *all\n+ core/ui/package.json\n{\"name\":\"ui\",\"main\":\"./x.js\"}\n+ core/ui/x.js", "core/ui/x.js"),
        ("a workspace that leads up", "+ app/a.ts\nimport 'ui';\n+ app/package.json\n{\"workspaces\":[\"../core/*\"]}\n+ core/ui/package.json\n{\"name\":\"ui\",\"main\":\"./x.js\"}\n+ core/ui/x.js", "core/ui/x.js"),
    ] {
        assert_eq!(Tree::new(files).found(&["core/**"]), [finding], "{name}");
    }
    let schemes = "+ app/a.ts\nimport 'npm:chalk@5'; import 'https://esm.sh/react';";
    assert_eq!(Tree::new(schemes).found(&["chalk"]), ["unresolved"]);
    assert_eq!(Tree::new(schemes).found(&["react"]), ["unresolved"]);
}

/// The name of a case, its files, what a rule forbids, and what it finds.
const LINKED: &[(&str, &str, &str, &[&str])] = &[
    ("folder", "+ app/a.ts\nimport './lnk/x';\n+ app/lnk -> ../core\n+ core/x.ts", "core/**", &["core/x.ts"]),
    ("folder-index", "+ app/a.ts\nimport './lnk';\n+ app/lnk -> ../core\n+ core/index.ts", "core/**", &["core/index.ts"]),
    ("file", "+ app/a.ts\nimport './x';\n+ app/x.ts -> ../core/x.ts\n+ core/x.ts", "core/**", &["core/x.ts"]),
    ("written-name", "+ app/a.ts\nimport './lnk/x';\n+ app/lnk -> ../core\n+ core/x.ts", "app/lnk/**", &["app/lnk/x.ts"]),
    ("name-between", "+ app/a.ts\nimport './lnk/x';\n+ app/lnk -> ../one\n+ one -> two\n+ two -> core\n+ core/x.ts", "two/**", &["two/x.ts"]),
    ("links-in-a-row", "+ app/a.ts\nimport './lnk/x';\n+ app/lnk -> ../one\n+ one -> two\n+ two -> core\n+ core/x.ts", "core/**", &["core/x.ts"]),
    ("paths", "+ app/a.ts\nimport '@/x';\n+ app/lnk -> ../core\n+ core/x.ts\n+ tsconfig.json\n{\"compilerOptions\":{\"paths\":{\"@/*\":[\"./app/lnk/*\"]}}}", "core/**", &["core/x.ts"]),
    ("base-url", "+ app/a.ts\nimport 'deep/x';\n+ app/lnk -> ../core\n+ core/deep/x.ts\n+ tsconfig.json\n{\"compilerOptions\":{\"baseUrl\":\"./app/lnk\"}}", "core/**", &["core/deep/x.ts"]),
    ("exports", "+ app/a.ts\nimport 'ui/x';\n+ package.json\n{\"workspaces\":[\"kit/*\"]}\n+ kit/ui/package.json\n{\"name\":\"ui\",\"exports\":{\"./x\":\"./lnk/x.ts\"}}\n+ kit/ui/lnk -> ../../core\n+ core/x.ts", "core/**", &["core/x.ts"]),
    ("workspace", "+ app/a.ts\nimport 'ui';\n+ package.json\n{\"workspaces\":[\"kit/*\"]}\n+ kit/ui -> ../core/ui\n+ core/ui/package.json\n{\"name\":\"ui\",\"main\":\"./x.js\"}\n+ core/ui/x.js", "core/**", &["core/ui/x.js"]),
    ("workspace-by-its-link", "+ app/a.ts\nimport 'ui';\n+ package.json\n{\"workspaces\":[\"kit/*\"]}\n+ kit/ui -> ../core/ui\n+ core/ui/package.json\n{\"name\":\"ui\",\"main\":\"./x.js\"}\n+ core/ui/x.js", "kit/**", &["kit/ui/x.js"]),
    ("folder-package", "+ app/a.ts\nimport './lnk/ui';\n+ app/lnk -> ../core\n+ core/ui/package.json\n{\"main\":\"./lib/x.js\"}\n+ core/ui/lib/x.js", "core/**", &["core/ui/lib/x.js"]),
    ("file-protocol", "+ app/a.ts\nimport 'q/x';\n+ app/package.json\n{\"dependencies\":{\"q\":\"file:./lnk/ui\"}}\n+ app/lnk -> ../core\n+ core/ui/package.json\n{}\n+ core/ui/x.js", "core/**", &["core/ui/x.js"]),
    ("missing-behind-a-link", "+ app/a.ts\nimport './lnk/made';\n+ app/lnk -> ../core\n+ core/x.ts", "core/**", &["unresolved"]),
    // Node and the compiler shorten the text before they ask for a file.
    ("left-again", "+ app/a.ts\nimport './lnk/../x';\n+ app/lnk -> ../core/deep\n+ core/deep/y.ts\n+ core/x.ts\n+ app/x.ts", "core/**", &[]),
    ("circle", "+ app/a.ts\nimport './lnk/x';\n+ app/lnk -> lnk\n+ core/x.ts", "core/**", &[]),
    ("outside", "+ app/a.ts\nimport './lnk/x';\n+ app/lnk -> ../../core\n+ core/x.ts", "core/**", &["unresolved"]),
];

#[test]
fn an_import_through_a_link_leads_to_the_place_of_the_file() {
    for (name, files, forbidden, found) in LINKED {
        let tree = Tree::new(files);
        assert_eq!(tree.found(&[forbidden]), *found, "{name}");
        let out = tree.answer(vec![rule("no", &["elsewhere/**"])], &[]).unwrap();
        let is_outside = *name == "outside";
        assert_eq!(findings(&out), if is_outside { vec!["unresolved"] } else { vec![] }, "{name}-allowed");
        let told = "\"app/lnk\" leads out of the repository, so nobody reads what an import finds behind it";
        assert_eq!(out.notices, if is_outside { vec![told] } else { vec![] }, "{name}");
    }
}

#[test]
fn a_name_in_another_case_is_told_and_does_not_block() {
    for (import, other) in [("../Core/x", Some("core/x.ts")), ("../core/X.js", Some("core/x.ts")), ("../core/x", None), ("../core/y", None), ("./lnk/X", Some("core/x.ts"))] {
        let tree = Tree::new(&format!("+ app/a.ts\n\nimport '{import}';\n+ app/lnk -> ../core\n+ core/x.ts"));
        let out = tree.answer(vec![rule("no", &["elsewhere/**"])], &[]).unwrap();
        let told = other.map(|other| format!("app/a.ts:1 imports \"{import}\", which is missing here; a computer that ignores case loads \"{other}\""));
        assert_eq!((findings(&out), out.notices), (vec![], Vec::from_iter(told)), "{import}");
    }
    // A package that no manifest lists is a doubt about a file, and the file is there.
    let tree = Tree::new("+ app/a.ts\nimport 'widget';\n+ core/package.json\n{\"name\":\"widget\",\"main\":\"./x.js\"}\n+ core/x.ts");
    let out = tree.answer(vec![rule("no", &["elsewhere/**"])], &[]).unwrap();
    assert_eq!((findings(&out), out.notices), (vec![], vec![]));
}

#[test]
fn non_platform_suffixes_do_not_match_when_extends_is_unread() {
    let unread = "{\"extends\":\"@tsconfig/node20/tsconfig.json\"}";
    let base = "+ u/foo.ts\n+ u/foo.server.ts\n+ u/btn.ts\n+ u/btn.stories.ts\n+ u/x.ts\n+ u/x.ios.ts\n+ u/x.native.ts";
    let honest = Tree::new(base).with("tsconfig.json", unread).with("app/a.ts", "import '../u/foo';\nimport '../u/btn';");
    assert_eq!(honest.found(&["**/*.server.ts", "**/*.stories.ts"]), Vec::<String>::new());
    // Platform endings still count when `extends` cannot be read.
    for platform in ["u/x.ios.ts", "u/x.native.ts"] {
        let tree = Tree::new(base).with("tsconfig.json", unread).with("app/a.ts", "import '../u/x';");
        assert_eq!(tree.found(&[platform]), ["unresolved"], "{platform}");
    }
    // Cheats beside it: importing the suffix directly or configuring `moduleSuffixes` explicitly still blocks.
    let direct = Tree::new(base).with("tsconfig.json", unread).with("app/a.ts", "import '../u/foo.server';");
    assert_eq!(direct.found(&["**/*.server.ts"]), ["u/foo.server.ts"]);
    let configured = Tree::new(base)
        .with("tsconfig.json", "{\"compilerOptions\":{\"moduleSuffixes\":[\".server\",\"\"]}}")
        .with("app/a.ts", "import '../u/foo';");
    assert_eq!(configured.found(&["**/*.server.ts"]), ["unresolved"]);
    let server_only = Tree::new(base)
        .with("tsconfig.json", "{\"compilerOptions\":{\"moduleSuffixes\":[\".server\"]}}")
        .with("app/a.ts", "import '../u/foo';");
    assert_eq!(server_only.found(&["**/*.server.ts"]), ["unresolved"], "bundlers load the plain file");
}

#[test]
fn a_file_that_has_only_platform_endings_is_found_when_extends_is_unread() {
    let both = "+ u/x.ios.ts\n+ u/x.android.ts\n+ u/y/index.web.tsx\n+ u/z.d.ts\n+ u/z.native.tsx\n+ u/s.server.ts\n+ index.ios.ts";
    let asked = |settings: &str, import: &str| Tree::new(both).with("tsconfig.json", settings).with("app/a.ts", format!("import '{import}';"));
    let unread = "{\"extends\":\"@tsconfig/node20/tsconfig.json\"}";
    for (import, forbidden, found) in [
        ("../u/x", "**/*.ios.ts", "unresolved"),
        ("../u/x.js", "**/*.ios.ts", "unresolved"),
        ("../u/x", "u/**", "u/x.android.ts"),
        ("../u/y", "u/y/**", "u/y/index.web.tsx"),
        ("..", "*.ts", "index.ios.ts"),
        // Types beside it say nothing about the file that is loaded.
        ("../u/z", "**/*.native.tsx", "unresolved"),
    ] {
        assert!(asked(unread, import).found(&[forbidden]).contains(&found.to_owned()), "{import} {forbidden}");
        assert_eq!(asked(unread, import).found(&["core/**"]), [""; 0], "{import}");
    }
    // The platform file can have another ending than the plain one.
    let mixed = |more: &str| Tree::new("+ u/x.ts").with(more, "export {};").with("tsconfig.json", unread).with("app/a.ts", "import '../u/x';");
    for file in ["u/x.ios.tsx", "u/x.web.js"] {
        assert_eq!(mixed(file).found(&[file]), ["unresolved"], "{file}");
    }
    for file in ["u/x.server.tsx", "u/x.ios.css"] {
        assert_eq!(mixed(file).found(&[file]), [""; 0], "{file}");
    }
    assert_eq!(asked(unread, "../u/s").found(&["**/*.server.ts"]), [""; 0]);
    assert_eq!(asked("{}", "../u/x").found(&["**/*.ios.ts"]), [""; 0]);
}
