/// Pliki proto crate'a leżą w `descriptors/files`: z cechą `rpc` z kodem usług, bez niej same typy
/// wiadomości.
fn main() {
    if std::env::var_os("CARGO_FEATURE_RPC").is_some() {
        korea_build::compile();
    } else {
        korea_build::compile_messages();
    }
}
