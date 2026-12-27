import sys


def main():
    args = sys.argv[1:]
    if args and args[0] == "crew":
        from .crew import main as crew_main
        crew_main(args[1:])
    elif args and args[0] == "report":
        from .reporting import main as report_main
        raise SystemExit(report_main(args[1:]))
    elif args and args[0] in ("--tray", "-t"):
        from .app import main as app_main
        app_main()
    else:
        from .app import main as app_main
        app_main()


if __name__ == "__main__":
    main()
