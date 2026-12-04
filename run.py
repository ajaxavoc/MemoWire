import multiprocessing

if __name__ == "__main__":
    multiprocessing.freeze_support()
    import sys
    if len(sys.argv) == 4 and sys.argv[1] == "--parse-source":
        from memowire.jobs import worker

        worker(sys.argv[2], sys.argv[3])
        sys.exit(0)

    import uvicorn
    from memowire.app import create_app

    server = uvicorn.Server(
        uvicorn.Config(create_app(), host="127.0.0.1", port=8765, access_log=False)
    )
    server.run()
