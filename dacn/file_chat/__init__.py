"""The research AI for one scanned Windows PE file: it reads with approved tools, answers in plain Vietnamese and cites its
evidence. It never runs the file, never changes the detector result and never acts on the file.

    case = ScanCase(config, case_id); agent = Agent(case, LocalModel()); result = agent.ask("File này dùng để làm gì?")
"""
