fn main() {
    println!("cargo:rerun-if-changed=assets/app.ico");
    let mut resource = winresource::WindowsResource::new();
    resource.set_icon("assets/app.ico").set("ProductName", "ProcessAnalyser").set("FileDescription", "ProcessAnalyser");
    resource.compile().expect("não foi possível incorporar o ícone");
}
