import 'dart:async';

import 'package:logging/logging.dart';
import 'package:sse_channel/sse_channel.dart';

import 'errors.dart';
import 'itransport.dart';
import 'log_redaction.dart';
import 'signalr_http_client.dart';
import 'utils.dart';

class ServerSentEventsTransport implements ITransport {
  // Properties
  final SignalRHttpClient _httpClient;
  final AccessTokenFactory? _accessTokenFactory;

  final Logger? _logger;
  final SecretRedactor _redactor;
  final bool _logMessageContent;
  SseChannel? _sseClient;
  StreamSubscription? _sseSubscription;
  String? _url;

  @override
  OnClose? onClose;

  @override
  OnReceive? onReceive;

  /// [redactor] hides token values in the log output and error text. Pass
  /// the one of the connection to share its known token values; by default the
  /// transport has its own.
  ServerSentEventsTransport(
      SignalRHttpClient httpClient,
      AccessTokenFactory? accessTokenFactory,
      Logger? logger,
      bool logMessageContent,
      {SecretRedactor? redactor})
      : _httpClient = httpClient,
        _accessTokenFactory = accessTokenFactory,
        _logger = logger,
        _redactor = redactor ?? SecretRedactor(),
        _logMessageContent = logMessageContent;

  // Methods
  @override
  Future<void> connect(String? url, TransferFormat transferFormat) async {
    assert(!isStringEmpty(url));
    _logger?.finest("(SSE transport) Connecting");

    // set url before accessTokenFactory because this.url is only for send and we set the auth header instead of the query string for send
    _url = url;

    if (_accessTokenFactory != null) {
      final token = await _accessTokenFactory!();
      _redactor.remember(token);
      if (!isStringEmpty(token)) {
        final encodedToken = Uri.encodeComponent(token);
        url = url! +
            (url.indexOf("?") < 0 ? "?" : "&") +
            "access_token=$encodedToken";
      }
    }

    var opened = false;
    if (transferFormat != TransferFormat.Text) {
      return Future.error(GeneralError(
          "The Server-Sent Events transport only supports the 'Text' transfer format"));
    }

    SseChannel client;
    try {
      client = SseChannel.connect(Uri.parse(url!));
      _logger?.finer('(SSE transport) connected to ${_redactor.redact(url)}');
      opened = true;
      _sseClient = client;
    } catch (e) {
      return Future.error(e);
    }

    _sseSubscription = _sseClient!.stream.listen((data) {
      if (onReceive != null) {
        try {
          _logger?.finest(
              '(SSE transport) data received. ${getDataDetail(data, _logMessageContent)}.');
          onReceive!(data);
        } catch (error) {
          _close(error: error);
          return;
        }
      }
    }, onError: (e) {
      _logger?.severe(
          '(SSE transport) error when listening to stream: ${_redactor.redact(e)}');
      if (opened) {
        _close(error: e);
      }
    });
  }

  @override
  Future<void> send(Object data) async {
    if (_sseClient == null) {
      return Future.error(
          new GeneralError("Cannot send until the transport is connected"));
    }
    await sendMessage(
      _logger,
      "SSE",
      _httpClient,
      _url,
      _accessTokenFactory,
      data,
      _logMessageContent,
    );
  }

  @override
  Future<void> stop() {
    _close();
    return Future.value(null);
  }

  _close({dynamic error}) {
    if (_sseClient != null) {
      final client = _sseClient;
      _sseClient = null;

      // Bug 18056: tear down the event stream for real. Only nulling the
      // reference left the underlying HTTP GET socket ESTABLISHED forever
      // when the local network interface disappeared (dropped VPN tunnel).
      _sseSubscription?.cancel();
      _sseSubscription = null;
      try {
        client?.close();
      } catch (e) {
        // Closing a dead transport must never throw into the close path.
        _logger?.finer('(SSE transport) error while closing channel: $e');
      }

      if (onClose != null) {
        Exception ex = (error is Exception)
            ? error
            : new GeneralError(
                error == null ? 'error' : _redactor.redact(error));

        onClose?.call(error: ex);
      }
    }
  }
}
