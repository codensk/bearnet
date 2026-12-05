use std::{env, fmt::Write, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=BEARNET_WEB_DIST");
    let mut routes = String::from("static ASSETS: &[(&str, &str, &[u8])] = &[\n");
    if let Some(dist) = env::var_os("BEARNET_WEB_DIST") {
        let dist = fs::canonicalize(dist).expect("locate the built BearNet web panel");
        println!("cargo:rerun-if-changed={}", dist.display());
        let index = dist.join("index.html");
        assert!(index.is_file(), "the web panel is missing index.html");
        writeln!(
            routes,
            "    (\"/index.html\", \"text/html; charset=utf-8\", include_bytes!({index:?})),"
        )
        .unwrap();

        let mut assets: Vec<_> = fs::read_dir(dist.join("assets"))
            .expect("locate production web assets")
            .map(|entry| entry.expect("read web asset").path())
            .collect();
        assets.sort();
        assert!(
            assets
                .iter()
                .any(|path| path.extension().is_some_and(|ext| ext == "js")),
            "the web panel is missing JavaScript",
        );
        for asset in assets {
            let name = asset.file_name().and_then(|name| name.to_str()).unwrap();
            assert!(
                asset.is_file()
                    && !asset.is_symlink()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte)),
                "invalid web asset",
            );
            let mime = match asset.extension().and_then(|ext| ext.to_str()) {
                Some("js") => "text/javascript; charset=utf-8",
                Some("css") => "text/css; charset=utf-8",
                Some("woff2") => "font/woff2",
                _ => panic!("unsupported web asset type: {name}"),
            };
            writeln!(
                routes,
                "    (\"/assets/{name}\", {mime:?}, include_bytes!({asset:?})),"
            )
            .unwrap();
        }
    }
    routes.push_str("];\n");
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(output.join("web_assets.rs"), routes).expect("write web asset table");
}
