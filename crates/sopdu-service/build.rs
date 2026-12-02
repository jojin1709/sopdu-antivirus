fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../sopdu-ui/assets/sopdu.ico");
        res.set("ProductName", "Sopdu Antivirus Service");
        res.set("CompanyName", "JOJIN JOHN");
        res.set("FileDescription", "Sopdu Antivirus Background Protection Service");
        let _ = res.compile();
    }
}
