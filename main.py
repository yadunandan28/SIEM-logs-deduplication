import sys
def main():
    sim_mode = "--sim" in sys.argv

    if sim_mode:
        print("Simulation (Faker traffic)")
        from simulator import run_simulation
        run_simulation()
    else:
        print("capture (real packets)")
        from traffic_capture import run_capture
        run_capture()


if __name__ == "__main__":
    main()