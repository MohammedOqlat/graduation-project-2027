import os

import requests

API_KEY = os.environ["WEATHER_API_KEY"]
BASE_URL = "https://api.weather-service.example.com/v1"


def get_forecast(city):
    response = requests.get(
        BASE_URL + "/forecast",
        params={"city": city, "key": API_KEY},
        timeout=10,
    )
    response.raise_for_status()
    return response.json()


if __name__ == "__main__":
    print(get_forecast("Amman"))
