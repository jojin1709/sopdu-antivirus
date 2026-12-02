fn main() {
    slint_build::compile("ui/app.slint").expect("Slint UI compilation failed");

    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/sopdu.ico");
        res.set("ProductName", "Sopdu Antivirus");
        res.set("CompanyName", "JOJIN JOHN");
        res.set("FileDescription", "Sopdu — Guardian of your frontier.");
        let _ = res.compile();
    }
}
