import time

from agent.core.agent import AegisAgent


def main():
    agent = AegisAgent()

    try:
        agent.start()

        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        print("\nShutdown requested.")

    finally:
        agent.stop()


if __name__ == "__main__":
    main()