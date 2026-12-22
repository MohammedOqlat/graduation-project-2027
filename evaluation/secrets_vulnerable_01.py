import requests

API_KEY = "a8f3c2e91b7d40569c1e3b7a5d2f8e04"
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
