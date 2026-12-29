from global_sentinel import create_app

app = create_app()

if __name__ == "__main__":
    import sys
    if "--open" in sys.argv:
        import webbrowser
        from werkzeug.serving import make_server
        server = make_server("127.0.0.1", 5001, app, threaded=True)
        webbrowser.open("http://127.0.0.1:5001")
        server.serve_forever()
    else:
        app.run(host="127.0.0.1", port=5001, debug=False)

