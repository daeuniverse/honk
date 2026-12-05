pub mod vocab;

/// A source's ordered alias claims; decoding stays with the source and allocates no index.
pub struct OptionReader<S>(pub S);

impl<S: IntoIterator> OptionReader<S> {
    pub fn read<T: PartialEq>(
        self,
        parse: impl FnMut(S::Item) -> Result<Option<T>, &'static str>,
        conflict: &'static str,
    ) -> Result<Option<T>, &'static str> {
        vocab::coalesce_equal(self.0.into_iter().map(parse), conflict)
    }
}

/// Decode compact Base64 in either alphabet, padded or unpadded. Embedded whitespace is invalid.
pub fn base64_decode_flexible(input: &str) -> Option<Vec<u8>> {
    use base64::{Engine as _, engine::general_purpose};
    let input = input.trim();
    [
        &general_purpose::URL_SAFE_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::STANDARD,
        &general_purpose::STANDARD_NO_PAD,
    ]
    .into_iter()
    .find_map(|engine| engine.decode(input).ok())
}
