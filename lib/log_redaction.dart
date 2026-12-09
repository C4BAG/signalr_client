import 'ihub_protocol.dart';

/// Marker that replaces a secret value in log output and in error text.
const String redactedMarker = "***";

// No pattern in this file uses a lookbehind: Safari and iOS web views before
// 16.4 reject it, and the package also runs in web builds. Where a pattern
// needs the character before a name, it captures it (or the start of the
// text) as group 1 and the replacement puts it back.

// access_token as query parameter, map or JSON key, plain or url encoded.
// Group 1: start of the text, a url encoded character such as %3F, or one
// character that is not part of a longer word. Group 2: name and separator.
// The value ends at & %26 # whitespace quotes ) } ; or a comma. Other percent
// escapes belong to the value.
final RegExp _accessToken = RegExp(
    r"""(^|%[0-9A-Fa-f]{2}|[^A-Za-z0-9_])""" +
        r"""(access_token['"]?[ \t]*(?:=|:|%3D)[ \t]*['"]?)""" +
        r"""((?:%(?!26)|[^&\s'";,)}%#])*)""",
    caseSensitive: false);

// Authorization header in text. Group 1: start of the text or one character
// that is not part of a longer header name. Group 2: name and separator.
// A quoted value (group 3 is the quote) is replaced up to the closing quote
// on the same line; the closing quote is left for a following match. Any other value (group 4) is replaced up to the end of
// the line or a closing brace, whatever its scheme. A comma does not end it,
// so a credential that contains commas is never cut in half; a sibling header
// after a comma on the same line is replaced with it.
final RegExp _authorization = RegExp(
    r"""(^|[^A-Za-z0-9_-])(authorization['"]?[ \t]*[:=][ \t]*)""" +
        r"""(?:(["'])[^\r\n]*?(?=\3)|([^\r\n}]*))""",
    caseSensitive: false);

String _replaceAuthorization(Match m) {
  final quote = m.group(3);
  if (quote != null) {
    return "${m.group(1)}${m.group(2)}$quote$redactedMarker";
  }
  final value = m.group(4)!;
  final credential = value.trimRight();
  if (credential.isEmpty) {
    return m.group(0)!;
  }
  // Keep the whitespace before the closing brace or the line end.
  return "${m.group(1)}${m.group(2)}$redactedMarker"
      "${value.substring(credential.length)}";
}

// Bearer or Basic followed by a full JWT (three base64url parts), outside of
// an Authorization header. Other words after Bearer or Basic are plain text.
final RegExp _schemeJwt = RegExp(
    r"\b(Bearer|Basic)([ \t]+)[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
    caseSensitive: false);

// Shortest secret that is replaced by its exact value. Shorter values would
// damage ordinary text.
const int _minKnownSecretLength = 6;

/// Returns the text of [value] with secrets replaced by [redactedMarker]:
/// every text in [secrets] (the exact token values, in the forms in which they
/// may appear), the value of every access_token (query parameter, map or JSON
/// key, url encoded or not), the value of every Authorization header in the
/// text, and a JWT after Bearer or Basic. Host, path and all other text are
/// kept.
///
/// Use it for everything that is written to a logger or put into an error
/// message and that may contain a url, headers or the text of an error.
String redactSecrets(Object? value, {Iterable<String> secrets = const []}) {
  var text = value.toString();
  for (final secret in secrets) {
    text = text.replaceAll(secret, redactedMarker);
  }
  return text
      .replaceAllMapped(_authorization, _replaceAuthorization)
      .replaceAllMapped(
          _accessToken, (m) => "${m.group(1)}${m.group(2)}$redactedMarker")
      .replaceAllMapped(
          _schemeJwt, (m) => "${m.group(1)}${m.group(2)}$redactedMarker");
}

/// Remembers the newest access token values of one connection and redacts them
/// by exact value (also url encoded) in addition to the patterns of
/// [redactSecrets]. An HttpConnection creates one and shares it with its
/// transports and with the HubConnection on top of it.
class SecretRedactor {
  /// Number of token values that are kept. The oldest value is dropped when a
  /// renewed token is added, so a long living transport does not accumulate
  /// every token it ever saw.
  static const int maxSecrets = 8;

  // Newest value last. Each entry holds the value and its url encoded form.
  final List<String> _values = [];
  final Map<String, String> _encoded = {};
  // Texts to replace, longest first.
  List<String> _replacements = const [];

  /// Number of remembered token values.
  int get secretCount => _values.length;

  /// Registers a token value that was handed out by an access token factory.
  void remember(String? secret) {
    if (secret == null ||
        secret.length < _minKnownSecretLength ||
        _values.contains(secret)) {
      return;
    }
    _values.add(secret);
    _encoded[secret] = Uri.encodeComponent(secret);
    if (_values.length > maxSecrets) {
      _encoded.remove(_values.removeAt(0));
    }
    _replacements = {..._values, ..._encoded.values}.toList()
      ..sort((a, b) => b.length.compareTo(a.length));
  }

  String redact(Object? value) => redactSecrets(value, secrets: _replacements);
}

/// Implemented by a connection that shares its [SecretRedactor], so that the
/// HubConnection on top of it hides the same token values in its log output
/// and error text. HttpConnection implements it. A custom IConnection may
/// implement it as well; without it the HubConnection uses the patterns of
/// [redactSecrets] only.
abstract class HasSecretRedactor {
  SecretRedactor get secretRedactor;
}

/// Returns the headers in the format of [MessageHeaders.toString] with the value
/// of the Authorization header replaced by [redactedMarker].
String redactHeaders(MessageHeaders? headers) {
  if (headers == null) {
    return "";
  }
  return headers.asMap.entries.map((e) {
    final isAuthorization = e.key.toLowerCase() ==
        MessageHeaders.AuthorizationHeaderName.toLowerCase();
    return '{ ${e.key}: ${isAuthorization ? redactedMarker : redactSecrets(e.value)} }';
  }).join(', ');
}
